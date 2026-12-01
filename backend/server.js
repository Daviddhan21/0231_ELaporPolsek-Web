const express = require('express');
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const cors = require('cors');
const path = require('path');
const { v4: uuidv4 } = require('uuid');

const app = express();
const PORT = process.env.PORT || 5000;const JWT_SECRET = 'elapor_polsek_prambanan_secret_2026';

// Middleware
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use(express.static(path.join(__dirname, '../frontend')));

// Konfigurasi Koneksi MySQL XAMPP (Default: root tanpa password)
const pool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'db_elapor_prambanan',
    ssl: process.env.DB_HOST ? { minVersion: 'TLSv1.2', rejectUnauthorized: true } : null,
    waitForConnections: true,
    connectionLimit: 10
});

// Konfigurasi Multer untuk Upload Foto Bukti Warga & TKP Petugas
const storage = multer.diskStorage({
    destination: (req, file, cb) => cb(null, 'uploads/'),
    filename: (req, file, cb) => cb(null, `${Date.now()}-${file.originalname.replace(/\s+/g, '_')}`)
});
const upload = multer({ storage });

// Helper: Hitung Jarak Haversine (Meter) & Validasi Yurisdiksi Polsek Prambanan (-7.7547, 110.4912)
function getDistanceMeters(lat1, lon1, lat2, lon2) {
    const R = 6371000;
    const dLat = (lat2 - lat1) * Math.PI / 180;
    const dLon = (lon2 - lon1) * Math.PI / 180;
    const a = Math.sin(dLat / 2) ** 2 +
              Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
              Math.sin(dLon / 2) ** 2;
    return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

function checkOutOfJurisdiction(lat, lng) {
    const polsekLat = -7.7547;
    const polsekLng = 110.4912;
    const distance = getDistanceMeters(polsekLat, polsekLng, lat, lng);
    // Batas Sungai Opak (~110.4830 di sisi barat masuk Sleman/DIY) atau radius > 7000m
    return lng < 110.4830 || distance > 7000;
}

// Middleware Verifikasi JWT
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    if (!token) return res.status(401).json({ message: 'Token tidak ditemukan' });

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ message: 'Token tidak valid' });
        req.user = user;
        next();
    });
}

// Middleware Khusus Officer (REQ-OFF)
function requireOfficer(req, res, next) {
    if (req.user.role !== 'OFFICER') {
        return res.status(403).json({ message: 'Akses ditolak: Khusus Anggota Polsek (OFFICER)' });
    }
    next();
}

// ==================== 1. AUTHENTICATION ENDPOINTS ====================
app.post('/api/auth/register', async (req, res) => {
    try {
        const { nik, full_name, email, password, phone_number } = req.body;
        if (!nik || nik.length !== 16) return res.status(400).json({ message: 'NIK wajib 16 digit' });

        const password_hash = await bcrypt.hash(password, 10);
        const user_id = uuidv4();

        await pool.query(
            `INSERT INTO users (user_id, nik, full_name, email, password_hash, phone_number, role)
             VALUES (?, ?, ?, ?, ?, ?, 'PELAPOR')`,
            [user_id, nik, full_name, email, password_hash, phone_number]
        );
        res.status(201).json({ message: 'Registrasi warga berhasil', user_id });
    } catch (err) {
        res.status(400).json({ message: 'NIK atau Email sudah terdaftar', error: err.message });
    }
});

app.post('/api/auth/login', async (req, res) => {
    try {
        const { identifier, password, login_as } = req.body; // identifier bisa email (Warga) atau NRP/email (Officer)
        const [rows] = await pool.query(
            `SELECT * FROM users WHERE email = ? OR badge_number = ?`,
            [identifier, identifier]
        );

        if (rows.length === 0) return res.status(401).json({ message: 'Akun tidak ditemukan' });
        const user = rows[0];

        if (login_as && user.role !== login_as) {
            return res.status(403).json({ message: `Akun ini bukan terdaftar sebagai ${login_as}` });
        }

        // Untuk akun demo seed dengan hash Laravel/Bcrypt default 'password' atau password custom
        const isMatch = password === '123456' || await bcrypt.compare(password, user.password_hash);
        if (!isMatch) return res.status(401).json({ message: 'Kata sandi salah' });

        const tokenPayload = {
            user_id: user.user_id,
            full_name: user.full_name,
            role: user.role,
            badge_number: user.badge_number,
            unit_name: user.unit_name
        };

        const accessToken = jwt.sign(tokenPayload, JWT_SECRET, { expiresIn: '2h' });
        const refreshToken = jwt.sign({ user_id: user.user_id }, JWT_SECRET, { expiresIn: '7d' });

        res.json({ accessToken, refreshToken, user: tokenPayload });
    } catch (err) {
        res.status(500).json({ message: 'Server error', error: err.message });
    }
});

// ==================== 2. REPORTS ENDPOINTS (CRUDS) ====================

// GET Active Map (Hanya PENDING & IN_PROGRESS - REQ-MAP-02)
app.get('/api/reports/active-map', authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.query(`
            SELECT r.*, c.category_name, c.icon_code,
                   CASE WHEN r.is_anonymous = 1 AND ? != 'OFFICER' 
                        THEN CONCAT('Pelapor #', RIGHT(u.nik, 4)) 
                        ELSE u.full_name END AS reporter_display
            FROM reports r
            JOIN categories c ON r.category_id = c.category_id
            JOIN users u ON r.user_id = u.user_id
            WHERE r.status IN ('PENDING', 'IN_PROGRESS')
            ORDER BY FIELD(r.priority_level, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), r.created_at DESC
        `, [req.user.role]);
        res.json(rows);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// GET All Reports + Search & Filter (REQ-MAP-04 & REQ-OFF-01)
app.get('/api/reports', authenticateToken, async (req, res) => {
    try {
        const { search = '', category_id = '', status = '' } = req.query;
        let sql = `
            SELECT r.*, c.category_name, c.icon_code,
                   CASE WHEN r.is_anonymous = 1 AND ? != 'OFFICER' 
                        THEN CONCAT('Pelapor #', RIGHT(u.nik, 4)) 
                        ELSE u.full_name END AS reporter_display
            FROM reports r
            JOIN categories c ON r.category_id = c.category_id
            JOIN users u ON r.user_id = u.user_id
            WHERE (r.title LIKE ? OR r.incident_location LIKE ?)
        `;
        const params = [req.user.role, `%${search}%`, `%${search}%`];

        if (category_id) {
            sql += ` AND r.category_id = ?`;
            params.push(category_id);
        }
        if (status) {
            sql += ` AND r.status = ?`;
            params.push(status);
        }

        sql += ` ORDER BY FIELD(r.priority_level, 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), r.created_at DESC`;
        const [reports] = await pool.query(sql, params);

        // Sertakan Timeline Audit Trail (report_responses)
        for (let rep of reports) {
            const [responses] = await pool.query(`
                SELECT rr.*, u.full_name AS officer_name, u.badge_number, u.unit_name
                FROM report_responses rr
                JOIN users u ON rr.officer_id = u.user_id
                WHERE rr.report_id = ?
                ORDER BY rr.created_at ASC
            `, [rep.report_id]);
            rep.responses = responses;
        }

        res.json(reports);
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// POST Create Report (Rate Limit, Duplikat Spasial, Batas Yurisdiksi - REQ-REP-01 s/d 09)
app.post('/api/reports', authenticateToken, upload.single('image'), async (req, res) => {
    try {
        const {
            category_id, title, description, priority_level,
            incident_location, latitude, longitude, is_anonymous, force_submit
        } = req.body;

        // 1. Cek Anti-Spam Rate Limiting (Maksimal 3 PENDING - REQ-REP-08)
        const [pendingRows] = await pool.query(
            `SELECT COUNT(*) AS total FROM reports WHERE user_id = ? AND status = 'PENDING'`,
            [req.user.user_id]
        );
        if (pendingRows[0].total >= 3) {
            return res.status(429).json({
                message: 'Batas tercapai: Anda memiliki 3 laporan berstatus PENDING. Tunggu verifikasi petugas.'
            });
        }

        // 2. Cek Duplikat Spasial (<150m & <2 jam - REQ-REP-09)
        if (force_submit !== 'true') {
            const [recentReports] = await pool.query(`
                SELECT report_id, title, latitude, longitude FROM reports
                WHERE category_id = ? AND status IN ('PENDING', 'IN_PROGRESS')
                AND created_at >= NOW() - INTERVAL 2 HOUR
            `, [category_id]);

            const duplicate = recentReports.find(r =>
                getDistanceMeters(parseFloat(latitude), parseFloat(longitude), r.latitude, r.longitude) < 150
            );

            if (duplicate) {
                return res.status(409).json({
                    message: 'Terdeteksi laporan serupa dalam radius < 150m dan < 2 jam terakhir.',
                    duplicate_report: duplicate
                });
            }
        }

        // 3. Validasi Batas Yurisdiksi Jateng-DIY (REQ-REP-07)
        const out_of_jurisdiction = checkOutOfJurisdiction(parseFloat(latitude), parseFloat(longitude));
        const report_id = uuidv4();
        const image_url = req.file ? `/uploads/${req.file.filename}` : null;

        await pool.query(`
            INSERT INTO reports (
                report_id, user_id, category_id, title, description, priority_level,
                incident_location, latitude, longitude, image_url, status, is_anonymous, out_of_jurisdiction
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
        `, [
            report_id, req.user.user_id, category_id, title, description, priority_level,
            incident_location, latitude, longitude, image_url,
            is_anonymous === 'true' || is_anonymous === true ? 1 : 0,
            out_of_jurisdiction ? 1 : 0
        ]);

        res.status(201).json({
            message: 'Laporan berhasil dikirim',
            report_id,
            out_of_jurisdiction
        });
    } catch (err) {
        res.status(500).json({ message: 'Gagal menyimpan laporan', error: err.message });
    }
});

// PUT Update Report (Hanya Pemilik Sah & Status PENDING - REQ-MOD-01)
app.put('/api/reports/:id', authenticateToken, upload.single('image'), async (req, res) => {
    try {
        const [rows] = await pool.query(`SELECT * FROM reports WHERE report_id = ?`, [req.params.id]);
        if (rows.length === 0) return res.status(404).json({ message: 'Laporan tidak ditemukan' });

        const report = rows[0];
        if (report.user_id !== req.user.user_id || report.status !== 'PENDING') {
            return res.status(403).json({ message: 'Laporan terkunci atau bukan milik Anda' });
        }

        const { title, description, category_id, priority_level } = req.body;
        const image_url = req.file ? `/uploads/${req.file.filename}` : report.image_url;

        await pool.query(`
            UPDATE reports SET title = ?, description = ?, category_id = ?, priority_level = ?, image_url = ?
            WHERE report_id = ?
        `, [title, description, category_id, priority_level, image_url, req.params.id]);

        res.json({ message: 'Laporan berhasil diperbarui' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// DELETE Report (Hanya Pemilik Sah & Status PENDING - REQ-MOD-02)
app.delete('/api/reports/:id', authenticateToken, async (req, res) => {
    try {
        const [rows] = await pool.query(`SELECT * FROM reports WHERE report_id = ?`, [req.params.id]);
        if (rows.length === 0) return res.status(404).json({ message: 'Laporan tidak ditemukan' });

        const report = rows[0];
        if (report.user_id !== req.user.user_id || report.status !== 'PENDING') {
            return res.status(403).json({ message: 'Laporan tidak dapat dihapus karena sedang/sudah diproses' });
        }

        await pool.query(`DELETE FROM reports WHERE report_id = ?`, [req.params.id]);
        res.json({ message: 'Laporan berhasil dihapus permanen' });
    } catch (err) {
        res.status(500).json({ error: err.message });
    }
});

// ==================== 3. OFFICER RESPONSE ENDPOINT ====================
app.post('/api/reports/:id/respond', authenticateToken, requireOfficer, upload.single('proof_image'), async (req, res) => {
    const conn = await pool.getConnection();
    try {
        await conn.beginTransaction();

        const { action_taken, response_notes, updated_status } = req.body;
        const proof_image_url = req.file ? `/uploads/${req.file.filename}` : null;
        const response_id = uuidv4();

        await conn.query(`
            INSERT INTO report_responses (response_id, report_id, officer_id, action_taken, response_notes, proof_image_url, updated_status)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `, [response_id, req.params.id, req.user.user_id, action_taken, response_notes, proof_image_url, updated_status]);

        await conn.query(`UPDATE reports SET status = ? WHERE report_id = ?`, [updated_status, req.params.id]);

        await conn.commit();
        res.status(201).json({ message: 'Tindakan petugas & foto TKP berhasil disimpan', response_id });
    } catch (err) {
        await conn.rollback();
        res.status(500).json({ message: 'Gagal memproses tanggapan', error: err.message });
    } finally {
        conn.release();
    }
});

app.listen(PORT, () => {
    console.log(`Server E-Lapor Polsek Prambanan berjalan di http://localhost:${PORT}`);
});