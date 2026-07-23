const express = require('express');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs/promises');
const path = require('path');
require('dotenv').config();

const app = express();
const port = process.env.PORT;

app.use(
  cors({
    origin: process.env.CORS_ORIGIN,
  })
);

// Need raw body for exactly verifying HMAC signatures in Node.js
app.use(express.text({ type: '*/*' }));

const BEARER_TOKEN = process.env.MUSIC_API_SECRET;
const HMAC_SECRET = process.env.MUSIC_HMAC_SECRET;
const dataFilePath = path.join(__dirname, 'data', 'music.json');

// Helper to write to JSON
async function writeMusicData(data) {
  const dir = path.dirname(dataFilePath);
  try {
    await fs.mkdir(dir, { recursive: true });
    
    let existing = { current: null, history: [] };
    try {
      const fileContents = await fs.readFile(dataFilePath, 'utf8');
      const parsed = JSON.parse(fileContents);
      if (parsed.title && !parsed.current) {
        existing.current = parsed;
      } else if (parsed.current || parsed.history) {
        existing = {
          current: parsed.current || null,
          history: parsed.history || []
        };
      }
    } catch (e) {
      // File might not exist yet, which is fine
    }

    // Check if the song has changed
    if (existing.current && existing.current.title) {
      const isSameSong = existing.current.title === data.title && existing.current.artist === data.artist;
      
      // If it's a new song, push the old one to the top of the history list
      if (!isSameSong) {
        existing.history.unshift(existing.current);
      }
    }

    // Cap history at 50 items
    if (existing.history.length > 50) {
      existing.history = existing.history.slice(0, 50);
    }

    // Set the new data as current
    existing.current = data;

    await fs.writeFile(dataFilePath, JSON.stringify(existing, null, 2), 'utf8');
  } catch (error) {
    console.error('Error writing music data:', error);
    throw error;
  }
}

// GET route to fetch the currently playing track
app.get('/api/music', async (req, res) => {
  try {
    const fileContents = await fs.readFile(dataFilePath, 'utf8');
    const data = JSON.parse(fileContents);
    return res.json(data);
  } catch (error) {
    if (error.code === 'ENOENT') {
      return res.status(404).json({ error: 'No music data available' });
    }
    return res.status(500).json({ error: 'Failed to retrieve data' });
  }
});

// POST route from the Android app
app.post('/api/music', async (req, res) => {
  try {
    const authHeader = req.headers['authorization'];
    if (authHeader !== `Bearer ${BEARER_TOKEN}`) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const timestampStr = req.headers['x-timestamp'];
    const nonce = req.headers['x-nonce'];
    const signature = req.headers['x-signature'];

    if (!timestampStr || !nonce || !signature) {
      return res.status(400).json({ error: 'Missing security headers' });
    }

    // Verify Timestamp (within 5 minutes)
    const timestamp = parseInt(timestampStr, 10);
    const nowInSeconds = Math.floor(Date.now() / 1000);
    if (Math.abs(nowInSeconds - timestamp) > 5 * 60) {
      return res.status(401).json({ error: 'Timestamp expired' });
    }

    const rawBody = req.body;

    // Verify HMAC
    const message = `${timestampStr}.${nonce}.${rawBody}`;
    const expectedSignature = crypto
      .createHmac('sha256', HMAC_SECRET)
      .update(message)
      .digest('hex');

    if (signature !== expectedSignature) {
      return res.status(401).json({ error: 'Invalid signature' });
    }

    const data = JSON.parse(rawBody);

    // Save the data
    await writeMusicData(data);

    return res.json({ success: true, message: 'Music data updated' });
  } catch (error) {
    console.error('Failed to update music data:', error);
    return res.status(500).json({ error: 'Internal Server Error' });
  }
});

app.listen(port, () => {
  console.log(`Music API is running on http://localhost:${port}`);
});
