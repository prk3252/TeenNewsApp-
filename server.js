// ═══════════════════════════════════════════════════════════════════════════════
//  BRIEF NEWS APP — COMPLETE BACKEND
//  File: server.js
//
//  ┌─────────────────────────────────────────────────────────────────────────┐
//  │  WHERE TO PUT THIS:                                                     │
//  │                                                                         │
//  │  1. DATABASE  →  supabase.com  (free PostgreSQL, no credit card)       │
//  │     • Create a project                                                  │
//  │     • Go to SQL Editor → paste and run the SQL at the bottom           │
//  │     • Copy your Project URL + service_role key                         │
//  │                                                                         │
//  │  2. BACKEND   →  railway.app   (free Node.js hosting)                  │
//  │     • Upload this file + package.json to a GitHub repo                 │
//  │     • Connect Railway to that repo                                      │
//  │     • Add environment variables (see .env section below)               │
//  │     • Get a live URL like: https://brief-api.up.railway.app            │
//  │                                                                         │
//  │  3. FRONTEND  →  netlify.com   (free, drag and drop)                   │
//  │     • Drag your news-app.html onto netlify.com                         │
//  │     • Update API_URL in the HTML to your Railway URL                   │
//  └─────────────────────────────────────────────────────────────────────────┘
//
//  INSTALL PACKAGES (run once in terminal):
//    npm install express cors dotenv @supabase/supabase-js jsonwebtoken bcryptjs express-rate-limit
//
//  START LOCALLY:
//    node server.js
//
//  ENVIRONMENT VARIABLES (create a .env file with these):
//    SUPABASE_URL=https://YOUR_PROJECT.supabase.co
//    SUPABASE_SERVICE_KEY=eyJ...your service role key...
//    JWT_SECRET=any_long_random_string_minimum_32_characters
//    PORT=4000
//    FRONTEND_URL=https://your-app.netlify.app
// ═══════════════════════════════════════════════════════════════════════════════

require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const rateLimit  = require('express-rate-limit');
const bcrypt     = require('bcryptjs');
const jwt        = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');

const app  = express();
const PORT = process.env.PORT || 4000;

// ─── SUPABASE CLIENT ──────────────────────────────────────────────────────────
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_KEY
);

// ─── MIDDLEWARE ───────────────────────────────────────────────────────────────
app.use(cors({
  origin: [
    process.env.FRONTEND_URL,
    'http://localhost:3000',
    'http://localhost:5500',
    'http://127.0.0.1:5500',
    'null' // allows file:// opening locally
  ],
  credentials: true
}));
app.use(express.json());
app.use('/api/', rateLimit({ windowMs: 15 * 60 * 1000, max: 200 }));

// ─── JWT HELPERS ──────────────────────────────────────────────────────────────
function signToken(user) {
  return jwt.sign(
    { id: user.id, email: user.email },
    process.env.JWT_SECRET,
    { expiresIn: '30d' }
  );
}

function verifyToken(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Login required.' });
  }
  try {
    req.user = jwt.verify(auth.split(' ')[1], process.env.JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
}

// ═══════════════════════════════════════════════════════════════════════════════
//  AUTH ROUTES
// ═══════════════════════════════════════════════════════════════════════════════

// POST /api/auth/signup
// Body: { email, password, display_name }
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { email, password, display_name } = req.body;
    if (!email || !password)      return res.status(400).json({ error: 'Email and password required.' });
    if (password.length < 6)      return res.status(400).json({ error: 'Password must be at least 6 characters.' });

    // Check duplicate
    const { data: existing } = await supabase.from('users').select('id').eq('email', email.toLowerCase()).maybeSingle();
    if (existing) return res.status(409).json({ error: 'An account with this email already exists.' });

    const password_hash = await bcrypt.hash(password, 12);

    const { data: user, error } = await supabase
      .from('users')
      .insert({ email: email.toLowerCase(), password_hash, display_name: display_name || email.split('@')[0], streak: 0, stories_read_today: 0 })
      .select('id, email, display_name, streak, stories_read_today, created_at')
      .single();
    if (error) throw error;

    res.status(201).json({ message: 'Account created!', token: signToken(user), user });
  } catch (err) {
    console.error('Signup error:', err.message);
    res.status(500).json({ error: 'Could not create account.' });
  }
});

// POST /api/auth/login
// Body: { email, password }
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required.' });

    const { data: user } = await supabase
      .from('users')
      .select('id, email, display_name, password_hash, streak, stories_read_today, preferred_color, created_at')
      .eq('email', email.toLowerCase())
      .maybeSingle();
    if (!user) return res.status(401).json({ error: 'No account found with this email.' });

    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(401).json({ error: 'Incorrect password.' });

    const { password_hash, ...safeUser } = user;
    res.json({ message: 'Logged in!', token: signToken(safeUser), user: safeUser });
  } catch (err) {
    console.error('Login error:', err.message);
    res.status(500).json({ error: 'Login failed.' });
  }
});

// GET /api/auth/me — returns current user profile
app.get('/api/auth/me', verifyToken, async (req, res) => {
  try {
    const { data: user, error } = await supabase
      .from('users')
      .select('id, email, display_name, streak, stories_read_today, preferred_color, created_at')
      .eq('id', req.user.id)
      .single();
    if (error || !user) return res.status(404).json({ error: 'User not found.' });
    res.json({ user });
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch profile.' });
  }
});

// POST /api/auth/streak — update streak when a story is read
app.post('/api/auth/streak', verifyToken, async (req, res) => {
  try {
    const { data: user } = await supabase
      .from('users')
      .select('streak, stories_read_today, last_read_date')
      .eq('id', req.user.id)
      .single();

    const today     = new Date().toISOString().split('T')[0];
    const yesterday = new Date(Date.now() - 86400000).toISOString().split('T')[0];
    let streak = user.streak;
    let count  = user.stories_read_today;

    if (user.last_read_date !== today) {
      count  = 1;
      streak = user.last_read_date === yesterday ? streak + 1 : 1;
    } else {
      count = Math.min(count + 1, 99);
    }

    const { data: updated } = await supabase
      .from('users')
      .update({ streak, stories_read_today: count, last_read_date: today })
      .eq('id', req.user.id)
      .select('streak, stories_read_today')
      .single();

    res.json({ streak: updated.streak, stories_read_today: updated.stories_read_today });
  } catch (err) {
    res.status(500).json({ error: 'Could not update streak.' });
  }
});

// POST /api/auth/color — save preferred color
app.post('/api/auth/color', verifyToken, async (req, res) => {
  try {
    const { color } = req.body;
    const allowed = ['orange','purple','blue','green'];
    if (!allowed.includes(color)) return res.status(400).json({ error: 'Invalid color.' });
    await supabase.from('users').update({ preferred_color: color }).eq('id', req.user.id);
    res.json({ message: 'Color saved.', color });
  } catch (err) {
    res.status(500).json({ error: 'Could not save color.' });
  }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  ARTICLES ROUTES
// ═══════════════════════════════════════════════════════════════════════════════

// GET /api/articles?category=Economy
app.get('/api/articles', async (req, res) => {
  try {
    const { category } = req.query;
    let q = supabase
      .from('articles')
      .select('id, region, country, category, tag, time_label, read_minutes, emoji, headline, summary, quick_explain, photo_url, inline_photo_url, source_name, published_at')
      .order('published_at', { ascending: false });
    if (category && category !== 'All') q = q.eq('category', category);
    const { data: articles, error } = await q;
    if (error) throw error;
    res.json({ articles });
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch articles.' });
  }
});

// GET /api/articles/daily5
app.get('/api/articles/daily5', async (req, res) => {
  try {
    const { data: articles, error } = await supabase
      .from('articles')
      .select('id, region, country, category, tag, time_label, read_minutes, emoji, headline, summary, quick_explain, photo_url, source_name, published_at')
      .eq('tag', 'TOP 5')
      .order('published_at', { ascending: false })
      .limit(5);
    if (error) throw error;
    res.json({ articles });
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch Daily 5.' });
  }
});

// GET /api/articles/:id — full article with vote counts
app.get('/api/articles/:id', async (req, res) => {
  try {
    const { data: article, error } = await supabase
      .from('articles')
      .select('*')
      .eq('id', req.params.id)
      .single();
    if (error || !article) return res.status(404).json({ error: 'Article not found.' });

    // Attach vote counts
    const { data: votes } = await supabase.from('votes').select('option_index').eq('article_id', req.params.id);
    const counts = [0, 0];
    (votes || []).forEach(v => { counts[v.option_index]++; });
    const total = counts[0] + counts[1];
    const percentages = total > 0 ? counts.map(c => Math.round(c / total * 100)) : [50, 50];

    res.json({ article, voteCounts: counts, votePercentages: percentages, totalVotes: total });
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch article.' });
  }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  SAVED ARTICLES ROUTES
// ═══════════════════════════════════════════════════════════════════════════════

// GET /api/saved
app.get('/api/saved', verifyToken, async (req, res) => {
  try {
    const { data, error } = await supabase
      .from('saved_articles')
      .select('article_id, saved_at, articles(id, region, country, category, tag, time_label, read_minutes, emoji, headline, summary, quick_explain, photo_url, source_name, published_at)')
      .eq('user_id', req.user.id)
      .order('saved_at', { ascending: false });
    if (error) throw error;
    const articles = data.map(row => ({ ...row.articles, saved_at: row.saved_at }));
    res.json({ articles });
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch saved articles.' });
  }
});

// POST /api/saved/:articleId
app.post('/api/saved/:articleId', verifyToken, async (req, res) => {
  try {
    const { error } = await supabase
      .from('saved_articles')
      .upsert({ user_id: req.user.id, article_id: req.params.articleId });
    if (error) throw error;
    res.json({ message: 'Saved.' });
  } catch (err) {
    res.status(500).json({ error: 'Could not save article.' });
  }
});

// DELETE /api/saved/:articleId
app.delete('/api/saved/:articleId', verifyToken, async (req, res) => {
  try {
    const { error } = await supabase
      .from('saved_articles')
      .delete()
      .eq('user_id', req.user.id)
      .eq('article_id', req.params.articleId);
    if (error) throw error;
    res.json({ message: 'Removed from saved.' });
  } catch (err) {
    res.status(500).json({ error: 'Could not remove article.' });
  }
});

// ═══════════════════════════════════════════════════════════════════════════════
//  VOTES ROUTES
// ═══════════════════════════════════════════════════════════════════════════════

// GET /api/votes/:articleId — public, no login needed
app.get('/api/votes/:articleId', async (req, res) => {
  try {
    const { data: votes, error } = await supabase
      .from('votes').select('option_index').eq('article_id', req.params.articleId);
    if (error) throw error;
    const counts = [0, 0];
    votes.forEach(v => { counts[v.option_index]++; });
    const total = counts[0] + counts[1];
    const percentages = total > 0 ? counts.map(c => Math.round(c / total * 100)) : [50, 50];
    res.json({ counts, percentages, total });
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch votes.' });
  }
});

// POST /api/votes/:articleId — requires login, one vote per user per article
// Body: { option_index: 0 or 1 }
app.post('/api/votes/:articleId', verifyToken, async (req, res) => {
  try {
    const { option_index } = req.body;
    if (option_index !== 0 && option_index !== 1) return res.status(400).json({ error: 'option_index must be 0 or 1.' });

    const { data: existing } = await supabase.from('votes').select('id')
      .eq('user_id', req.user.id).eq('article_id', req.params.articleId).maybeSingle();
    if (existing) return res.status(409).json({ error: 'You already voted on this article.' });

    const { error } = await supabase.from('votes').insert({ user_id: req.user.id, article_id: req.params.articleId, option_index });
    if (error) throw error;

    // Return updated counts
    const { data: votes } = await supabase.from('votes').select('option_index').eq('article_id', req.params.articleId);
    const counts = [0, 0];
    votes.forEach(v => { counts[v.option_index]++; });
    const total = counts[0] + counts[1];
    const percentages = counts.map(c => Math.round(c / total * 100));
    res.json({ message: 'Vote recorded!', counts, percentages, total });
  } catch (err) {
    res.status(500).json({ error: 'Could not record vote.' });
  }
});

// ─── HEALTH CHECK ──────────────────────────────────────────────────────────────
app.get('/', (req, res) => {
  res.json({ status: 'ok', app: 'Brief News API', version: '1.0.0', timestamp: new Date().toISOString() });
});

app.use((req, res) => res.status(404).json({ error: 'Not found.' }));
app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Server error.' }); });

app.listen(PORT, () => console.log(`✅  Brief News API → http://localhost:${PORT}`));


// ═══════════════════════════════════════════════════════════════════════════════
//  DATABASE SCHEMA — paste this into Supabase SQL Editor and click Run
// ═══════════════════════════════════════════════════════════════════════════════
/*
CREATE TABLE IF NOT EXISTS users (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email               TEXT UNIQUE NOT NULL,
  password_hash       TEXT NOT NULL,
  display_name        TEXT,
  streak              INTEGER DEFAULT 0,
  stories_read_today  INTEGER DEFAULT 0,
  last_read_date      DATE,
  preferred_color     TEXT DEFAULT 'orange',
  created_at          TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS articles (
  id                    UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  region                TEXT NOT NULL,
  country               TEXT NOT NULL,
  category              TEXT NOT NULL,
  tag                   TEXT NOT NULL,
  time_label            TEXT,
  read_minutes          INTEGER DEFAULT 2,
  emoji                 TEXT,
  headline              TEXT NOT NULL,
  summary               TEXT,
  quick_explain         JSONB,
  photo_url             TEXT,
  inline_photo_url      TEXT,
  source_name           TEXT,
  detail_what_happened  TEXT,
  detail_who_involved   TEXT,
  detail_where          TEXT,
  detail_why_matters    TEXT,
  detail_status         TEXT,
  poll_question         TEXT,
  poll_option_a         TEXT,
  poll_option_b         TEXT,
  published_at          TIMESTAMPTZ DEFAULT NOW(),
  created_at            TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS saved_articles (
  id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  article_id  UUID NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
  saved_at    TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, article_id)
);

CREATE TABLE IF NOT EXISTS votes (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  article_id    UUID NOT NULL REFERENCES articles(id) ON DELETE CASCADE,
  option_index  INTEGER NOT NULL CHECK (option_index IN (0,1)),
  voted_at      TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE(user_id, article_id)
);

-- Indexes for speed
CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at DESC);
CREATE INDEX IF NOT EXISTS idx_articles_category  ON articles(category);
CREATE INDEX IF NOT EXISTS idx_articles_tag        ON articles(tag);
CREATE INDEX IF NOT EXISTS idx_saved_user          ON saved_articles(user_id);
CREATE INDEX IF NOT EXISTS idx_votes_article       ON votes(article_id);
*/
