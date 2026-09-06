const express = require('express');
const mysql = require('mysql2');
const cookieParser = require('cookie-parser');
const axios = require('axios');
const logger = require('./logger');

const app = express();
const port = 3000;

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// Database connection
// In a real app, these should be environment variables. For our lab, hardcoding is fine for now.
const db = mysql.createConnection({
    host: 'localhost',
    user: 'root', // Make sure to use your actual MySQL user and password in your environment
    password: 'changeme',
    database: 'sentinelforge'
});

db.connect((err) => {
    if (err) {
        logger.error('Error connecting to MySQL database', { error: err.message });
        console.error('Failed to connect to DB. Ensure MySQL is running and credentials are correct.');
    } else {
        logger.info('Connected to MySQL database', { event_type: 'system_startup' });
        console.log('Connected to DB');
    }
});

// ==========================================
// VULNERABILITY 1: SQL Injection
// ==========================================
app.post('/api/login', (req, res) => {
    const { username, password } = req.body;

    // VULNERABLE CODE: Raw string concatenation!
    const query = `SELECT * FROM users WHERE username='${username}' AND password='${password}'`;

    // Log the incoming request structure (useful for Wazuh detection)
    logger.info('Login attempt', {
        event_type: 'suspicious_input', // We can flag all login attempts for SIEM analysis
        vulnerability_context: 'sqli_potential',
        endpoint: '/api/login',
        username_input: username,
        query_executed: query // Logging the raw query helps us prove the injection happened
    });

    db.query(query, (err, results) => {
        if (err) {
            logger.error('Database query error', { error: err.message, query });
            return res.status(500).json({ error: 'Database error' });
        }

        if (results.length > 0) {
            const user = results[0];

            // Structured Security Event: Successful login
            logger.info('Successful authentication', {
                event_type: 'authentication_success',
                user_id: user.id,
                username: user.username,
                role: user.role
            });

            // For now, just set a simple cookie (we'll make this vulnerable later for Broken Auth)
            res.cookie('session_token', user.id, { httpOnly: true });
            res.json({ message: 'Login successful', user: { id: user.id, username: user.username, role: user.role } });
        } else {
            // Structured Security Event: Failed login
            logger.warn('Failed authentication', {
                event_type: 'authentication_failure',
                reason: 'invalid_credentials',
                username_input: username
            });
            res.status(401).json({ error: 'Invalid credentials' });
        }
    });
});

// ==========================================
// VULNERABILITY 2: IDOR (Insecure Direct Object Reference)
// ==========================================
app.get('/api/notes/:id', (req, res) => {
    const noteId = req.params.id;
    const userId = req.cookies.session_token; // Assume user is logged in via cookie

    // VULNERABLE CODE: We fetch the note by ID, but we NEVER check if note.user_id === userId
    const query = `SELECT * FROM notes WHERE id = ?`;

    logger.info('Note access attempt', {
        event_type: 'resource_access',
        vulnerability_context: 'idor_potential',
        endpoint: `/api/notes/${noteId}`,
        requested_object: noteId,
        requesting_user: userId || 'unauthenticated'
    });

    db.query(query, [noteId], (err, results) => {
        if (err) return res.status(500).json({ error: 'Database error' });

        if (results.length > 0) {
            const note = results[0];

            // Log the authorization failure (even though we STILL return the data!)
            if (note.user_id != userId) {
                logger.warn('Authorization failure (simulated for logs, but access granted!)', {
                    event_type: 'authorization_failure',
                    vulnerability_context: 'idor',
                    requested_object: noteId,
                    object_owner: note.user_id,
                    user_id: userId || 'unauthenticated',
                    endpoint: `/api/notes/${noteId}`
                });
            }

            // IDOR: We return the note without checking ownership.
            res.json(note);
        } else {
            res.status(404).json({ error: 'Note not found' });
        }
    });
});

// ==========================================
// VULNERABILITY 3: Broken Authentication
// ==========================================
app.get('/api/admin', (req, res) => {
    // VULNERABLE CODE: We just check if a cookie says "admin=true". No signature validation.
    // An attacker can simply set this cookie in their browser to bypass auth.
    const isAdmin = req.cookies.admin === 'true';
    const userId = req.cookies.session_token || 'unauthenticated';

    if (isAdmin) {
        logger.info('Admin access granted', {
            event_type: 'authentication_success',
            vulnerability_context: 'broken_auth',
            endpoint: '/api/admin',
            user_id: userId
        });
        res.json({ message: 'Welcome to the admin panel!', secret: 'Flag{broken_auth_success}' });
    } else {
        logger.warn('Admin access denied', {
            event_type: 'authentication_failure',
            reason: 'missing_admin_cookie',
            endpoint: '/api/admin',
            user_id: userId
        });
        res.status(403).json({ error: 'Forbidden. Admin access required.' });
    }
});

// ==========================================
// VULNERABILITY 4: SSRF (Server-Side Request Forgery)
// ==========================================
app.post('/api/preview', async (req, res) => {
    const { url } = req.body;

    if (!url) {
        return res.status(400).json({ error: 'URL is required in the body' });
    }

    logger.info('Outbound request initiated', {
        event_type: 'outbound_request',
        vulnerability_context: 'ssrf',
        destination: url,
        blocked: false
    });

    try {
        // VULNERABLE CODE: We fetch whatever URL the user provides without validating it.
        // It could be http://localhost:3000, http://169.254.169.254 (cloud metadata), or an internal service.
        const response = await axios.get(url, { timeout: 3000 });

        // Return the first 500 characters of the fetched content
        res.json({
            message: 'Preview generated',
            preview: (typeof response.data === 'string' ? response.data : JSON.stringify(response.data)).substring(0, 500)
        });
    } catch (error) {
        logger.error('Outbound request failed', { error: error.message, destination: url });
        res.status(500).json({ error: 'Failed to fetch preview' });
    }
});

// Start the server
app.listen(port, () => {
    logger.info(`Server listening at http://localhost:${port}`, { event_type: 'system_startup' });
    console.log(`Server listening at http://localhost:${port}`);
});
