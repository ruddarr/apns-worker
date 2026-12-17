import { env, createExecutionContext, waitOnExecutionContext } from 'cloudflare:test';
import { describe, it, expect } from 'vitest';
import worker, { buildNotificationPayload } from '../src/worker';
import episodeFileDelete from '../payloads/series-episode-file-delete.json';
import manualInteraction from '../payloads/series-interaction-required.json';

describe('worker', () => {
	it('returns 400 for request with empty body', async () => {
		const request = new Request('http://example.com', { method: 'POST' });
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		const body = await response.json();
		expect(response.status).toBe(400);
		expect(body.message).toBe('invalid JSON body');
	});

	it('returns 400 for request with invalid JSON body', async () => {
		const request = new Request('http://example.com', {
			method: 'POST',
			body: 'not json',
			headers: { 'content-type': 'application/json' },
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		const body = await response.json();
		expect(response.status).toBe(400);
		expect(body.message).toBe('invalid JSON body');
	});

	it('returns 400 for request with valid JSON but invalid path', async () => {
		const request = new Request('http://example.com/unknown', {
			method: 'POST',
			body: JSON.stringify({ eventType: 'Test' }),
			headers: { 'content-type': 'application/json' },
		});
		const ctx = createExecutionContext();
		const response = await worker.fetch(request, env, ctx);
		await waitOnExecutionContext(ctx);
		expect(response.status).toBe(400);
	});

	async function webhook(authorization) {
		const request = new Request(`http://example.com/push/${btoa('1700000001:' + 'a'.repeat(32))}`, {
			method: 'POST',
			body: JSON.stringify({ eventType: 'Grab' }),
			headers: { 'content-type': 'application/json', authorization },
		});

		const ctx = createExecutionContext();
		const response = await worker.fetch(request, { ...env, WEBHOOK_SECRET: 'secret' }, ctx);
		await waitOnExecutionContext(ctx);

		return { status: response.status, body: await response.json() };
	}

	it('returns 403 for a webhook signature that is not valid base64', async () => {
		const { status, body } = await webhook(`Basic ${btoa('ruddarr:not*valid*base64')}`);
		expect(status).toBe(403);
		expect(body.message).toBe('invalid webhook signature');
	});

	it('returns 403 for webhook credentials without a password', async () => {
		const { status, body } = await webhook(`Basic ${btoa('ruddarr')}`);
		expect(status).toBe(403);
		expect(body.message).toBe('invalid webhook signature');
	});

	it('returns 403 for a webhook Authorization header that is not valid base64', async () => {
		const { status, body } = await webhook('Basic !!!');
		expect(status).toBe(403);
		expect(body.message).toBe('invalid webhook signature');
	});

	it('accepts a valid webhook signature', async () => {
		const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
		const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`1700000001:${'a'.repeat(32)}`));
		const signature = btoa(String.fromCharCode(...new Uint8Array(mac)));

		const { status, body } = await webhook(`Basic ${btoa(`ruddarr:${signature}`)}`);
		expect(status).toBe(410);
		expect(body.message).toBe('webhook URL expired');
	});

	async function register(account, token, entitledAt, userAgent = 'Ruddarr/1 CFNetwork/1 Darwin/1') {
		const key = await crypto.subtle.importKey('raw', new TextEncoder().encode('secret'), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
		const mac = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${account}:${token}`));
		const signature = btoa(String.fromCharCode(...new Uint8Array(mac)));

		const request = new Request('http://example.com/register', {
			method: 'POST',
			body: JSON.stringify({ account, token, entitledAt, signature }),
			headers: { 'content-type': 'application/json', 'user-agent': userAgent },
		});

		const ctx = createExecutionContext();
		const response = await worker.fetch(request, { ...env, WEBHOOK_SECRET: 'secret' }, ctx);
		await waitOnExecutionContext(ctx);

		return response.status;
	}

	it('keeps the newest entitlement when another device registers an older one', async () => {
		const account = 'b'.repeat(32);
		const now = Math.floor(Date.now() / 1000);

		expect(await register(account, 'phone', now - 86400)).toBe(201);
		expect(await register(account, 'tablet', now - 86400 * 60)).toBe(201);

		const data = await env.STORE.get(account, { type: 'json' });
		expect(data.entitledAt).toBe(now - 86400);
		expect(data.devices).toEqual(['phone', 'tablet']);
	});

	it('caps an entitlement from the future at the current time', async () => {
		const account = 'c'.repeat(32);
		const now = Math.floor(Date.now() / 1000);

		expect(await register(account, 'phone', now + 86400 * 365)).toBe(201);

		const data = await env.STORE.get(account, { type: 'json' });
		expect(data.entitledAt).toBeGreaterThanOrEqual(now);
		expect(data.entitledAt).toBeLessThan(now + 60);
	});

	it('caps a stored entitlement from the future when a device registers', async () => {
		const account = 'd'.repeat(32);
		const now = Math.floor(Date.now() / 1000);

		await env.STORE.put(account, JSON.stringify({ devices: ['phone'], entitledAt: now + 86400 * 365 }));

		expect(await register(account, 'phone', now)).toBe(200);

		const data = await env.STORE.get(account, { type: 'json' });
		expect(data.entitledAt).toBeGreaterThanOrEqual(now);
		expect(data.entitledAt).toBeLessThan(now + 60);
	});
	it('keeps a fresh entitlement when another device registers at the same time', async () => {
		const account = '1'.repeat(32);
		const now = Math.floor(Date.now() / 1000);

		await env.STORE.put(account, JSON.stringify({ devices: ['phone', 'tablet'], entitledAt: now - 86400 * 40 }));

		const statuses = await Promise.all([
			register(account, 'phone', now),
			register(account, 'tablet', now - 86400 * 60),
		]);

		expect(statuses).toEqual([200, 200]);

		const data = await env.STORE.get(account, { type: 'json' });
		expect(data.entitledAt).toBeGreaterThanOrEqual(now);
	});

	it('records what each device sent when it registered', async () => {
		const account = 'e'.repeat(32);
		const now = Math.floor(Date.now() / 1000);

		expect(await register(account, 'phone', now - 86400, 'Ruddarr/1100 CFNetwork/3826 Darwin/25.1.0')).toBe(201);
		expect(await register(account, 'tablet', now - 86400 * 60, 'Ruddarr/1000 CFNetwork/3800 Darwin/25.0.0')).toBe(201);

		const phone = await env.STORE.get(`registration:${account}:phone`, { type: 'json' });
		const tablet = await env.STORE.get(`registration:${account}:tablet`, { type: 'json' });
		expect(phone).toMatchObject({ entitledAt: now - 86400, userAgent: 'Ruddarr/1100 CFNetwork/3826 Darwin/25.1.0' });
		expect(tablet).toMatchObject({ entitledAt: now - 86400 * 60, userAgent: 'Ruddarr/1000 CFNetwork/3800 Darwin/25.0.0' });
		expect(tablet.registeredAt).toBeGreaterThanOrEqual(now);

		const data = await env.STORE.get(account, { type: 'json' });
		expect(data.entitledAt).toBe(now - 86400);
	});

	it('records a registration without writing an unchanged account', async () => {
		const account = 'f'.repeat(32);
		const now = Math.floor(Date.now() / 1000);
		const stored = { devices: ['phone'], entitledAt: now - 86400 };

		await env.STORE.put(account, JSON.stringify(stored));

		expect(await register(account, 'phone', now - 86400 * 45)).toBe(200);

		expect(await env.STORE.get(account, { type: 'json' })).toEqual(stored);

		const phone = await env.STORE.get(`registration:${account}:phone`, { type: 'json' });
		expect(phone.registeredAt).toBeGreaterThanOrEqual(now);
		expect(phone.entitledAt).toBe(now - 86400 * 45);
	});

	it('removes registrations stored in the account when it writes the account', async () => {
		const account = '2'.repeat(32);
		const now = Math.floor(Date.now() / 1000);

		await env.STORE.put(account, JSON.stringify({ devices: ['phone'], entitledAt: now - 86400, registrations: { phone: {} } }));

		expect(await register(account, 'phone', now)).toBe(200);

		const data = await env.STORE.get(account, { type: 'json' });
		expect(data.registrations).toBeUndefined();
	});
});

describe('buildNotificationPayload', () => {
	it('sends the series, season and episode for a deleted episode file', () => {
		const { aps } = buildNotificationPayload({ ...episodeFileDelete, instanceName: 'Sonarr' });

		expect(aps.alert['loc-key']).toBe('NOTIFICATION_EPISODE_FILE_DELETED_BODY');
		expect(aps.alert['loc-args']).toEqual(['The New Pope', '1', '1']);
	});

	it('falls back to the release title when a manual interaction has no status messages', () => {
		const { aps } = buildNotificationPayload({ ...manualInteraction, downloadStatusMessages: [] });

		expect(aps.alert.subtitle).toBeNull();
		expect(aps.alert.body).toBe(manualInteraction.release.releaseTitle);
	});
});
