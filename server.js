// VulnLib — Intentionally Vulnerable Library Portal
// For security training purposes only — run locally in VirtualBox

const express = require('express');
const bodyParser = require('body-parser');
const cors = require('cors');
const mysql = require('mysql2/promise');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const fetch = require('node-fetch');
const path = require('path');

const app = express();
const PORT = 3000;

// VULNERABLE: Weak JWT secret — easy to crack
const JWT_SECRET = 'secret123';

app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(express.static(__dirname));

// Database connection
const db = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: '',
  database: 'vulnlib',
  waitForConnections: true
});

// ================================================================
// AUTH MIDDLEWARE
// VULNERABLE: Does not verify JWT signature properly in some routes
// ================================================================

function verifyToken(req, res, next) {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// VULNERABLE: Weak token check — only decodes, does not verify signature
function weakVerifyToken(req, res, next) {
  const token = req.headers['authorization']?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token provided' });
  try {
    // VULNERABLE: Using decode instead of verify — signature not checked
    const decoded = jwt.decode(token);
    req.user = decoded;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// ================================================================
// AUTH ROUTES
// ================================================================

// Register
app.post('/api/register', async (req, res) => {
  const { username, email, password } = req.body;
  if (!username || !email || !password)
    return res.status(400).json({ error: 'All fields required' });

  try {
    const hashed = await bcrypt.hash(password, 10);
    await db.execute(
      'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
      [username, email, hashed]
    );
    res.json({ message: 'Account created successfully' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY')
      return res.status(400).json({ error: 'Username or email already exists' });
    res.status(500).json({ error: 'Registration failed' });
  }
});

// Login — returns JWT
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  try {
    const [rows] = await db.execute('SELECT * FROM users WHERE email = ?', [email]);
    if (!rows.length) return res.status(401).json({ error: 'Invalid credentials' });

    const user = rows[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });

    // JWT payload includes role — VULNERABLE to JWT attack
    const token = jwt.sign(
      { id: user.id, username: user.username, email: user.email, role: user.role },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    res.json({
      message: 'Login successful',
      token,
      user: { id: user.id, username: user.username, role: user.role }
    });
  } catch (err) {
    res.status(500).json({ error: 'Login failed' });
  }
});

// ================================================================
// BOOK ROUTES
// ================================================================

// Get all books — public
app.get('/api/books', async (req, res) => {
  try {
    const [books] = await db.execute('SELECT * FROM books');
    res.json(books);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load books' });
  }
});

// Get single book — public
app.get('/api/books/:id', async (req, res) => {
  try {
    const [books] = await db.execute('SELECT * FROM books WHERE id = ?', [req.params.id]);
    if (!books.length) return res.status(404).json({ error: 'Book not found' });
    res.json(books[0]);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load book' });
  }
});

// ================================================================
// USER PROFILE ROUTES
// VULNERABLE TO IDOR: No ownership check on userId parameter
// ================================================================

// Get user profile — VULNERABLE: any logged-in user can view any profile
app.get('/api/profile/:userId', verifyToken, async (req, res) => {
  try {
    // VULNERABLE: Uses URL parameter directly, no check that req.user.id === req.params.userId
    const [users] = await db.execute(
      'SELECT id, username, email, bio, role, created_at FROM users WHERE id = ?',
      [req.params.userId]
    );
    if (!users.length) return res.status(404).json({ error: 'User not found' });
    res.json(users[0]);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load profile' });
  }
});

// Get user loans — VULNERABLE: any logged-in user can view any user's loans
app.get('/api/loans/:userId', verifyToken, async (req, res) => {
  try {
    // VULNERABLE: No ownership check
    const [loans] = await db.execute(
      `SELECT loans.id, books.title, books.author, loans.borrowed_at, loans.returned_at
       FROM loans JOIN books ON loans.book_id = books.id
       WHERE loans.user_id = ?`,
      [req.params.userId]
    );
    res.json(loans);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load loans' });
  }
});

// Get user reviews — VULNERABLE: any logged-in user can view any user's reviews
app.get('/api/reviews/:userId', verifyToken, async (req, res) => {
  try {
    // VULNERABLE: No ownership check
    const [reviews] = await db.execute(
      `SELECT reviews.id, books.title, reviews.rating, reviews.content, reviews.created_at
       FROM reviews JOIN books ON reviews.book_id = books.id
       WHERE reviews.user_id = ?`,
      [req.params.userId]
    );
    res.json(reviews);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load reviews' });
  }
});

// Submit a review
app.post('/api/books/:id/review', verifyToken, async (req, res) => {
  const { rating, content } = req.body;
  try {
    await db.execute(
      'INSERT INTO reviews (user_id, book_id, rating, content) VALUES (?, ?, ?, ?)',
      [req.user.id, req.params.id, rating, content]
    );
    res.json({ message: 'Review submitted' });
  } catch (err) {
    res.status(500).json({ error: 'Failed to submit review' });
  }
});

// ================================================================
// SSRF VULNERABLE ROUTE
// VULNERABLE: Fetches any URL the user provides — no validation
// ================================================================

app.get('/api/fetch', verifyToken, async (req, res) => {
  const { url } = req.query;
  if (!url) return res.status(400).json({ error: 'URL parameter required' });

  try {
    // VULNERABLE: Fetches any URL including internal addresses
    const response = await fetch(url, { timeout: 5000 });
    const text = await response.text();
    res.json({
      url: url,
      status: response.status,
      body: text.substring(0, 2000)
    });
  } catch (err) {
    res.status(500).json({ error: `Fetch failed: ${err.message}`, url: url });
  }
});

// ================================================================
// ADMIN ROUTES
// VULNERABLE TO BROKEN ACCESS CONTROL
// ================================================================

// VULNERABLE: Uses weakVerifyToken — JWT signature not verified
// Also: only checks role from token payload, which can be forged
app.get('/api/admin/users', weakVerifyToken, async (req, res) => {
  // VULNERABLE: role comes from decoded token, not from database
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  try {
    const [users] = await db.execute(
      'SELECT id, username, email, role, created_at FROM users'
    );
    res.json(users);
  } catch (err) {
    res.status(500).json({ error: 'Failed to load users' });
  }
});

// VULNERABLE: Same weak token + role check
app.get('/api/admin/dashboard', weakVerifyToken, async (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  try {
    const [[userCount]] = await db.execute('SELECT COUNT(*) as count FROM users');
    const [[bookCount]] = await db.execute('SELECT COUNT(*) as count FROM books');
    const [[loanCount]] = await db.execute('SELECT COUNT(*) as count FROM loans');
    res.json({
      totalUsers: userCount.count,
      totalBooks: bookCount.count,
      activeLoans: loanCount.count,
      message: 'Welcome to the admin dashboard'
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to load dashboard' });
  }
});

// VULNERABLE: Delete any user — no signature verification
app.delete('/api/admin/users/:id', weakVerifyToken, async (req, res) => {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Admin access required' });
  }
  try {
    await db.execute('DELETE FROM users WHERE id = ?', [req.params.id]);
    res.json({ message: `User ${req.params.id} deleted` });
  } catch (err) {
    res.status(500).json({ error: 'Failed to delete user' });
  }
});

// ================================================================
// SERVE FRONTEND
// ================================================================

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, () => {
  console.log(`VulnLib running at http://127.0.0.1:${PORT}`);
  console.log('WARNING: This app is intentionally vulnerable. For training only.');
});
