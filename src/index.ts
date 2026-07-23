import { Hono } from 'hono';
import { cors } from 'hono/cors';

type Bindings = {
  MUSIC_KV: KVNamespace;
  MUSIC_API_SECRET?: string;
  MUSIC_HMAC_SECRET?: string;
};

type MusicTrack = {
  title?: string;
  artist?: string;
  album?: string;
  artwork?: string;
  listenedAt?: string;
  isCurrentlyPlaying?: boolean;
};

type StoredMusicData = {
  current: MusicTrack | null;
  history: MusicTrack[];
};

const app = new Hono<{ Bindings: Bindings }>();

// Enable CORS for frontend requests
app.use('*', cors());

// Helper for HMAC-SHA256 signature verification using Web Crypto API
async function verifyHmac(secret: string, message: string, expectedHex: string): Promise<boolean> {
  try {
    const encoder = new TextEncoder();
    const keyData = encoder.encode(secret);
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyData,
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['sign']
    );
    const signature = await crypto.subtle.sign('HMAC', cryptoKey, encoder.encode(message));
    const hex = Array.from(new Uint8Array(signature))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    return hex.toLowerCase() === expectedHex.toLowerCase();
  } catch (err) {
    return false;
  }
}

// Global error handler for clean JSON responses
app.onError((err, c) => {
  console.error('Unhandled error:', err);
  return c.json({ error: 'Internal Server Error', message: err.message }, 500);
});

// GET /api/music — Fetch current song & history
app.get('/api/music', async (c) => {
  if (!c.env.MUSIC_KV) {
    return c.json({ current: null, history: [], warning: 'MUSIC_KV binding missing in Cloudflare settings' });
  }
  const data = await c.env.MUSIC_KV.get<StoredMusicData>('MUSIC_DATA', 'json');
  if (!data) {
    return c.json({ current: null, history: [] });
  }
  return c.json(data);
});

// POST /api/music — Update from Android app
app.post('/api/music', async (c) => {
  const bearerToken = c.env.MUSIC_API_SECRET;
  const hmacSecret = c.env.MUSIC_HMAC_SECRET;

  const authHeader = c.req.header('authorization');
  if (authHeader !== `Bearer ${bearerToken}`) {
    return c.json({ error: 'Unauthorized' }, 401);
  }

  const timestampStr = c.req.header('x-timestamp');
  const nonce = c.req.header('x-nonce');
  const signature = c.req.header('x-signature');

  if (!timestampStr || !nonce || !signature) {
    return c.json({ error: 'Missing security headers' }, 400);
  }

  // Verify timestamp window (within ±5 minutes = 300 seconds)
  const timestamp = parseInt(timestampStr, 10);
  const nowInSeconds = Math.floor(Date.now() / 1000);
  if (isNaN(timestamp) || Math.abs(nowInSeconds - timestamp) > 300) {
    return c.json({ error: 'Timestamp expired' }, 401);
  }

  const rawBody = await c.req.text();
  const message = `${timestampStr}.${nonce}.${rawBody}`;

  const isValidSig = await verifyHmac(hmacSecret, message, signature);
  if (!isValidSig) {
    return c.json({ error: 'Invalid signature' }, 401);
  }

  let incoming: MusicTrack;
  try {
    incoming = JSON.parse(rawBody);
  } catch (err) {
    return c.json({ error: 'Invalid JSON body' }, 400);
  }

  if (!c.env.MUSIC_KV) {
    return c.json({ error: 'MUSIC_KV binding missing in Cloudflare settings' }, 500);
  }

  // Read existing KV data or initialize defaults
  let existing = (await c.env.MUSIC_KV.get<StoredMusicData>('MUSIC_DATA', 'json')) || {
    current: null,
    history: [],
  };

  // Push previous song to history if track title has changed
  if (existing.current && existing.current.title) {
    const isSameSong =
      existing.current.title === incoming.title &&
      existing.current.artist === incoming.artist;

    if (!isSameSong) {
      existing.history.unshift(existing.current);
    }
  }

  // Cap history at 50 tracks
  if (existing.history.length > 50) {
    existing.history = existing.history.slice(0, 50);
  }

  // Update current track
  existing.current = incoming;

  // Persist back to Cloudflare KV
  await c.env.MUSIC_KV.put('MUSIC_DATA', JSON.stringify(existing));

  return c.json({ success: true, message: 'Music data updated' });
});

export default app;
