/**
 * Smart Mentor-Mentee Management System
 * Academic Record and Student Performance Monitoring
 * Department: B.Sc. Computer Science
 * 
 * Express Server with RESTful APIs, PostgreSQL / SQLite connectivity,
 * Sequential Round-Robin Mentor Allocation, C Analytics Engine, and Python Reporting.
 */

const express = require('express');
const cors = require('cors');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const { spawn } = require('child_process');
require('dotenv').config();

const db = require('./database/db');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'mentor_mentee_secret_key_2026';

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Ensure uploads folder exists
const uploadDir = path.join(__dirname, 'uploads');
if (!fs.existsSync(uploadDir)) {
    fs.mkdirSync(uploadDir, { recursive: true });
}

// Multer Storage Configuration for Document Repository
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadDir);
    },
    filename: (req, file, cb) => {
        const uniqueSuffix = Date.now() + '-' + Math.round(Math.random() * 1E9);
        const ext = path.extname(file.originalname);
        const base = path.basename(file.originalname, ext).replace(/[^a-zA-Z0-9]/g, '_');
        cb(null, `${base}-${uniqueSuffix}${ext}`);
    }
});
const upload = multer({ storage, limits: { fileSize: 10 * 1024 * 1024 } }); // 10MB limit

// Authentication Middleware
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];

    if (!token) {
        return res.status(401).json({ success: false, message: 'Authentication required. Please log in.' });
    }

    jwt.verify(token, JWT_SECRET, (err, user) => {
        if (err) {
            return res.status(403).json({ success: false, message: 'Session expired or invalid token.' });
        }
        req.user = user;
        next();
    });
}

function requireAdmin(req, res, next) {
    if (req.user.role !== 'admin') {
        return res.status(403).json({ success: false, message: 'Admin access required.' });
    }
    next();
}

// -------------------------------------------------------------
// 1. AUTHENTICATION & REGISTRATION APIs
// -------------------------------------------------------------

// Login
app.post('/api/auth/login', async (req, res) => {
    try {
        const { username, password } = req.body;
        if (!username || !password) {
            return res.status(400).json({ success: false, message: 'Username and password are required.' });
        }

        const { rows } = await db.query('SELECT * FROM users WHERE username = $1', [username.trim()]);
        if (rows.length === 0) {
            return res.status(401).json({ success: false, message: 'Invalid username or password.' });
        }

        const user = rows[0];
        const match = await bcrypt.compare(password, user.password_hash);
        if (!match) {
            return res.status(401).json({ success: false, message: 'Invalid username or password.' });
        }

        let profile = null;
        if (user.role === 'student') {
            const { rows: stRows } = await db.query('SELECT * FROM students WHERE user_id = $1', [user.id]);
            if (stRows.length > 0) profile = stRows[0];
        } else if (user.role === 'mentor') {
            const { rows: mRows } = await db.query('SELECT * FROM mentors WHERE user_id = $1', [user.id]);
            if (mRows.length > 0) profile = mRows[0];
        }

        const payload = {
            id: user.id,
            username: user.username,
            full_name: user.full_name,
            email: user.email,
            role: user.role,
            student_id: profile && user.role === 'student' ? profile.id : null,
            mentor_id: profile && user.role === 'mentor' ? profile.id : null
        };

        const token = jwt.sign(payload, JWT_SECRET, { expiresIn: '12h' });

        res.json({
            success: true,
            message: 'Login successful',
            token,
            user: payload,
            profile,
            dbType: db.getDbType()
        });
    } catch (err) {
        console.error('Login error:', err);
        res.status(500).json({ success: false, message: 'Server error during login: ' + err.message });
    }
});

// Automatically distribute students as evenly as possible across all mentors.
// If there are no mentors, students remain unassigned until a mentor registers.
async function rebalanceMentorAssignments() {
    const { rows: mentors } = await db.query('SELECT id FROM mentors ORDER BY id ASC');
    const { rows: students } = await db.query('SELECT id FROM students ORDER BY id ASC');

    if (mentors.length === 0) {
        await db.query('UPDATE students SET mentor_id = NULL');
        return;
    }

    for (let i = 0; i < students.length; i++) {
        const mentorId = mentors[i % mentors.length].id;
        await db.query('UPDATE students SET mentor_id = $1 WHERE id = $2', [mentorId, students[i].id]);
    }
}

app.post('/api/auth/register', async (req, res) => {
    try {
        const {
            role, username, password, full_name, email, phone,
            roll_no, prn, department, class_year, current_semester,
            parent_name, parent_phone, parent_email, address,
            emp_id, designation, cabin_no, specialization
        } = req.body;

        if (!role || !username || !password || !full_name || !email) {
            return res.status(400).json({ success: false, message: 'Role, username, password, full name, and email are required.' });
        }
        if (!['student', 'mentor'].includes(role)) {
            return res.status(400).json({ success: false, message: 'Invalid role. Choose either student or mentor.' });
        }

        const cleanUsername = String(username).trim();
        const cleanEmail = String(email).trim();

        // Validate role-specific fields BEFORE creating the user. This prevents
        // failed registrations from leaving orphaned user accounts behind.
        if (role === 'student' && (!String(roll_no || '').trim() || !String(prn || '').trim())) {
            return res.status(400).json({ success: false, message: 'Roll Number and PRN are required for student registration.' });
        }
        if (role === 'mentor' && !String(emp_id || '').trim()) {
            return res.status(400).json({ success: false, message: 'Faculty / Employee ID is required for mentor registration.' });
        }

        const { rows: existing } = await db.query(
            'SELECT id FROM users WHERE LOWER(TRIM(username)) = LOWER(TRIM($1)) OR LOWER(TRIM(email)) = LOWER(TRIM($2))',
            [cleanUsername, cleanEmail]
        );
        if (existing.length > 0) {
            return res.status(400).json({ success: false, message: 'Username or Email is already registered.' });
        }

        if (role === 'student') {
            const { rows: stExisting } = await db.query(
                'SELECT id FROM students WHERE LOWER(TRIM(roll_no)) = LOWER(TRIM($1)) OR LOWER(TRIM(prn)) = LOWER(TRIM($2))',
                [String(roll_no).trim(), String(prn).trim()]
            );
            if (stExisting.length > 0) {
                return res.status(400).json({ success: false, message: 'A student with this Roll Number or PRN already exists.' });
            }
        } else {
            const { rows: mExisting } = await db.query(
                'SELECT id FROM mentors WHERE LOWER(TRIM(emp_id)) = LOWER(TRIM($1))',
                [String(emp_id).trim()]
            );
            if (mExisting.length > 0) {
                return res.status(400).json({ success: false, message: 'A mentor with this Employee ID already exists.' });
            }
        }

        const password_hash = await bcrypt.hash(password, 10);
        const insertUser = await db.query(
            `INSERT INTO users (username, password_hash, full_name, email, phone, role)
             VALUES ($1, $2, $3, $4, $5, $6)`,
            [cleanUsername, password_hash, String(full_name).trim(), cleanEmail, String(phone || '').trim(), role]
        );
        const newUserId = insertUser.insertId || insertUser.rows[0].id;

        if (role === 'student') {
            // Assign the student to the mentor with the smallest current load.
            const { rows: mentorLoad } = await db.query(`
                SELECT m.id, COUNT(s.id) AS mentee_count
                FROM mentors m
                LEFT JOIN students s ON s.mentor_id = m.id
                GROUP BY m.id
                ORDER BY CAST(mentee_count AS INTEGER) ASC, m.id ASC
            `);
            const assignedMentorId = mentorLoad.length ? mentorLoad[0].id : null;

            await db.query(`
                INSERT INTO students
                (user_id, roll_no, prn, department, class_year, current_semester, mentor_id,
                 parent_name, parent_phone, parent_email, address, cgpa, attendance_pct)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 0.00, 0.00)
            `, [
                newUserId, String(roll_no).trim(), String(prn).trim(),
                department || 'B.Sc. Computer Science', class_year || 'Third Year (TY B.Sc.)',
                parseInt(current_semester || 5, 10), assignedMentorId,
                parent_name || '', parent_phone || '', parent_email || '', address || ''
            ]);

            await rebalanceMentorAssignments();

            return res.status(201).json({
                success: true,
                message: `Student account registered successfully!${assignedMentorId ? ' You have been automatically allocated to an available faculty mentor.' : ' Mentor will be assigned once mentors register.'}`
            });
        }

        await db.query(`
            INSERT INTO mentors (user_id, emp_id, department, designation, cabin_no, specialization)
            VALUES ($1, $2, $3, $4, $5, $6)
        `, [
            newUserId, String(emp_id).trim(), department || 'B.Sc. Computer Science',
            designation || 'Assistant Professor', cabin_no || 'Staff Room CS', specialization || 'Computer Science'
        ]);

        await rebalanceMentorAssignments();

        return res.status(201).json({
            success: true,
            message: 'Faculty Mentor account created successfully! You can now log in.'
        });
    } catch (err) {
        console.error('Registration error:', err);
        // SQLite uniqueness errors should be shown as a useful validation message.
        if (/UNIQUE constraint failed/i.test(err.message)) {
            return res.status(400).json({ success: false, message: 'Username, email, roll number, PRN or Employee ID already exists.' });
        }
        res.status(500).json({ success: false, message: 'Registration failed: ' + err.message });
    }
});

// Current User Session
app.get('/api/auth/me', authenticateToken, async (req, res) => {
    try {
        res.json({ success: true, user: req.user, dbType: db.getDbType() });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// -------------------------------------------------------------
// 2. STUDENT & MENTEE MANAGEMENT APIs
// -------------------------------------------------------------

app.get('/api/students', authenticateToken, async (req, res) => {
    try {
        let sql = `
            SELECT s.*, u.full_name, u.email, u.phone,
                   mu.full_name AS mentor_name, m.emp_id AS mentor_emp_id
            FROM students s
            JOIN users u ON s.user_id = u.id
            LEFT JOIN mentors m ON s.mentor_id = m.id
            LEFT JOIN users mu ON m.user_id = mu.id
        `;
        const params = [];

        if (req.user.role === 'mentor' && req.user.mentor_id) {
            sql += ` WHERE s.mentor_id = $1`;
            params.push(req.user.mentor_id);
        } else if (req.query.mentor_id) {
            sql += ` WHERE s.mentor_id = $1`;
            params.push(req.query.mentor_id);
        }

        sql += ` ORDER BY s.roll_no ASC`;

        const { rows } = await db.query(sql, params);
        res.json({ success: true, count: rows.length, students: rows });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.get('/api/students/:id', authenticateToken, async (req, res) => {
    try {
        const studentId = req.params.id;

        if (req.user.role === 'student' && String(req.user.student_id) !== String(studentId)) {
            return res.status(403).json({ success: false, message: 'Students can only view their own profile.' });
        }
        if (req.user.role === 'mentor') {
            const { rows: assigned } = await db.query('SELECT id FROM students WHERE id = $1 AND mentor_id = $2', [studentId, req.user.mentor_id]);
            if (!assigned.length) return res.status(403).json({ success: false, message: 'You can only access your assigned mentees.' });
        }

        const { rows: stRows } = await db.query(`
            SELECT s.*, u.full_name, u.email, u.phone,
                   m.emp_id AS mentor_emp_id, mu.full_name AS mentor_name, mu.email AS mentor_email,
                   m.designation AS mentor_designation, m.cabin_no AS mentor_cabin
            FROM students s
            JOIN users u ON s.user_id = u.id
            LEFT JOIN mentors m ON s.mentor_id = m.id
            LEFT JOIN users mu ON m.user_id = mu.id
            WHERE s.id = $1
        `, [studentId]);

        if (stRows.length === 0) {
            return res.status(404).json({ success: false, message: 'Student not found.' });
        }

        const student = stRows[0];

        const [academics, attendance, meetings, projects, documents, alerts] = await Promise.all([
            db.query(`SELECT * FROM academic_records WHERE student_id = $1 ORDER BY semester, subject_code`, [studentId]),
            db.query(`SELECT * FROM attendance_records WHERE student_id = $1 ORDER BY semester, subject_name`, [studentId]),
            db.query(`SELECT m.*, u.full_name AS mentor_name FROM meetings m JOIN mentors mt ON m.mentor_id = mt.id JOIN users u ON mt.user_id = u.id WHERE m.student_id = $1 ORDER BY m.meeting_date DESC`, [studentId]),
            db.query(`SELECT * FROM assignments_projects WHERE student_id = $1 ORDER BY submission_date DESC`, [studentId]),
            db.query(`SELECT * FROM documents WHERE student_id = $1 ORDER BY uploaded_at DESC`, [studentId]),
            db.query(`SELECT * FROM performance_alerts WHERE student_id = $1 ORDER BY created_at DESC`, [studentId])
        ]);

        res.json({
            success: true,
            student,
            academics: academics.rows,
            attendance: attendance.rows,
            meetings: meetings.rows,
            projects: projects.rows,
            documents: documents.rows,
            alerts: alerts.rows
        });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// Mentor removes/unassigns student from their mentorship list
app.post('/api/mentor/remove-student', authenticateToken, async (req, res) => {
    try {
        const { student_id } = req.body;
        if (!student_id) {
            return res.status(400).json({ success: false, message: 'Student ID is required.' });
        }

        if (req.user.role === 'mentor') {
            await db.query('UPDATE students SET mentor_id = NULL WHERE id = $1 AND mentor_id = $2', [student_id, req.user.mentor_id]);
        } else if (req.user.role === 'admin') {
            await db.query('UPDATE students SET mentor_id = NULL WHERE id = $1', [student_id]);
        } else {
            return res.status(403).json({ success: false, message: 'Unauthorized action.' });
        }

        res.json({ success: true, message: 'Student has been removed from your mentee list.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// Admin deletes a student completely
app.delete('/api/admin/students/:id', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const studentId = req.params.id;
        const { rows: st } = await db.query('SELECT user_id FROM students WHERE id = $1', [studentId]);
        if (st.length > 0) {
            await db.query('DELETE FROM users WHERE id = $1', [st[0].user_id]);
        } else {
            await db.query('DELETE FROM students WHERE id = $1', [studentId]);
        }
        res.json({ success: true, message: 'Student account and associated records deleted permanently.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// Admin deletes a mentor completely
app.delete('/api/admin/mentors/:id', authenticateToken, requireAdmin, async (req, res) => {
    try {
        const mentorId = req.params.id;
        const { rows: m } = await db.query('SELECT user_id FROM mentors WHERE id = $1', [mentorId]);
        if (m.length > 0) {
            await db.query('UPDATE students SET mentor_id = NULL WHERE mentor_id = $1', [mentorId]);
            await db.query('DELETE FROM mentors WHERE id = $1', [mentorId]);
            await db.query('DELETE FROM users WHERE id = $1', [m[0].user_id]);
            await rebalanceMentorAssignments();
        }
        res.json({ success: true, message: 'Faculty Mentor account deleted successfully and students were automatically reallocated.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// -------------------------------------------------------------
// 3. ACADEMICS & ATTENDANCE APIs
// -------------------------------------------------------------

app.post('/api/academic', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'mentor') return res.status(403).json({ success: false, message: 'Only mentors can add academic marks.' });
        const { student_id, semester, subject_name, subject_code, credits, internal_marks, external_marks } = req.body;
        const { rows: assigned } = await db.query('SELECT id FROM students WHERE id=$1 AND mentor_id=$2', [student_id, req.user.mentor_id]);
        if (!assigned.length) return res.status(403).json({ success: false, message: 'You can only update marks for your assigned mentees.' });
        if (!student_id || !subject_name || !subject_code) {
            return res.status(400).json({ success: false, message: 'Student ID, subject name, and subject code are required.' });
        }

        const intMarks = parseFloat(internal_marks || 0);
        const extMarks = parseFloat(external_marks || 0);
        const totalMarks = intMarks + extMarks;
        const gradePoint = parseFloat((totalMarks / 10).toFixed(1));
        const status = totalMarks >= 40 ? 'Pass' : 'Backlog';

        await db.query(`
            INSERT INTO academic_records 
            (student_id, semester, subject_name, subject_code, credits, internal_marks, external_marks, total_marks, grade_point, status)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
        `, [student_id, semester || 5, subject_name, subject_code, credits || 4, intMarks, extMarks, totalMarks, gradePoint, status]);

        res.json({ success: true, message: 'Academic record added successfully.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.put('/api/academic/:id', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'mentor') return res.status(403).json({ success: false, message: 'Only mentors can update academic marks.' });
        const { semester, subject_name, subject_code, credits, internal_marks, external_marks } = req.body;
        const { rows: record } = await db.query('SELECT ar.student_id FROM academic_records ar JOIN students s ON s.id=ar.student_id WHERE ar.id=$1 AND s.mentor_id=$2', [req.params.id, req.user.mentor_id]);
        if (!record.length) return res.status(403).json({ success: false, message: 'You can only update marks for your assigned mentees.' });
        const intMarks=parseFloat(internal_marks||0), extMarks=parseFloat(external_marks||0), totalMarks=intMarks+extMarks;
        const gradePoint=parseFloat((totalMarks/10).toFixed(1)), status=totalMarks>=40?'Pass':'Backlog';
        await db.query('UPDATE academic_records SET semester=$1,subject_name=$2,subject_code=$3,credits=$4,internal_marks=$5,external_marks=$6,total_marks=$7,grade_point=$8,status=$9 WHERE id=$10', [semester||5,subject_name,subject_code,credits||4,intMarks,extMarks,totalMarks,gradePoint,status,req.params.id]);
        res.json({ success:true, message:'Academic record updated successfully.' });
    } catch(err) { res.status(500).json({ success:false, message:err.message }); }
});

app.delete('/api/academic/:id', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'mentor') return res.status(403).json({ success: false, message: 'Only mentors can modify academic marks.' });
        const { rows: record } = await db.query('SELECT ar.id FROM academic_records ar JOIN students s ON s.id=ar.student_id WHERE ar.id=$1 AND s.mentor_id=$2', [req.params.id, req.user.mentor_id]);
        if (!record.length) return res.status(403).json({ success: false, message: 'You can only modify marks for your assigned mentees.' });
        await db.query('DELETE FROM academic_records WHERE id = $1', [req.params.id]);
        res.json({ success: true, message: 'Academic record deleted.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.post('/api/attendance', authenticateToken, async (req, res) => {
    try {
        if (req.user.role !== 'mentor') return res.status(403).json({ success:false, message:'Only mentors can add attendance.' });
        const { student_id, semester, subject_name, total_lectures, attended_lectures } = req.body;
        const { rows: assigned } = await db.query('SELECT id FROM students WHERE id=$1 AND mentor_id=$2', [student_id, req.user.mentor_id]);
        if (!assigned.length) return res.status(403).json({ success:false, message:'You can only update attendance for your assigned mentees.' });
        const total = parseInt(total_lectures || 40, 10);
        const attended = parseInt(attended_lectures || 0, 10);
        const percentage = total > 0 ? parseFloat(((attended / total) * 100).toFixed(1)) : 0.0;

        await db.query(`
            INSERT INTO attendance_records (student_id, semester, subject_name, total_lectures, attended_lectures, percentage)
            VALUES ($1, $2, $3, $4, $5, $6)
        `, [student_id, semester || 5, subject_name, total, attended, percentage]);

        if (percentage < 75.0) {
            await db.query(`
                INSERT INTO performance_alerts (student_id, alert_type, message, severity)
                VALUES ($1, $2, $3, $4)
            `, [
                student_id,
                'Low Attendance',
                `Attendance dropped to ${percentage}% in ${subject_name} (< 75% required).`,
                'High'
            ]);
        }

        res.json({ success: true, message: 'Attendance record saved successfully.', percentage });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// -------------------------------------------------------------
app.put('/api/attendance/:id', authenticateToken, async (req,res)=>{
    try {
        if(req.user.role!=='mentor') return res.status(403).json({success:false,message:'Only mentors can update attendance.'});
        const {semester,subject_name,total_lectures,attended_lectures}=req.body;
        const total=parseInt(total_lectures||0,10), attended=parseInt(attended_lectures||0,10);
        if(total<=0||attended<0||attended>total) return res.status(400).json({success:false,message:'Attendance values are invalid.'});
        const percentage=parseFloat(((attended/total)*100).toFixed(1));
        const {rows:record}=await db.query('SELECT ar.student_id FROM attendance_records ar JOIN students s ON s.id=ar.student_id WHERE ar.id=$1 AND s.mentor_id=$2',[req.params.id,req.user.mentor_id]);
        if(!record.length) return res.status(403).json({success:false,message:'You can only update attendance for your assigned mentees.'});
        await db.query('UPDATE attendance_records SET semester=$1,subject_name=$2,total_lectures=$3,attended_lectures=$4,percentage=$5 WHERE id=$6',[semester||5,subject_name,total,attended,percentage,req.params.id]);
        res.json({success:true,message:'Attendance updated successfully.',percentage});
    } catch(err){res.status(500).json({success:false,message:err.message});}
});

// 4. MEETINGS, PROJECTS & DOCUMENTS APIs
// -------------------------------------------------------------

app.get('/api/meetings', authenticateToken, async (req, res) => {
    try {
        let sql = `
            SELECT m.*, u.full_name AS student_name, s.roll_no, mu.full_name AS mentor_name
            FROM meetings m
            JOIN students s ON m.student_id = s.id
            JOIN users u ON s.user_id = u.id
            JOIN mentors mt ON m.mentor_id = mt.id
            JOIN users mu ON mt.user_id = mu.id
        `;
        const params = [];

        if (req.user.role === 'student' && req.user.student_id) {
            sql += ` WHERE m.student_id = $1`;
            params.push(req.user.student_id);
        } else if (req.user.role === 'mentor' && req.user.mentor_id) {
            sql += ` WHERE m.mentor_id = $1`;
            params.push(req.user.mentor_id);
        } else if (req.query.student_id) {
            sql += ` WHERE m.student_id = $1`;
            params.push(req.query.student_id);
        }

        sql += ` ORDER BY m.meeting_date DESC`;

        const { rows } = await db.query(sql, params);
        res.json({ success: true, meetings: rows });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.post('/api/meetings', authenticateToken, async (req, res) => {
    try {
        const { student_id, meeting_date, agenda, discussion_notes, mentor_remarks, action_items, status } = req.body;
        
        let mentorId = req.user.mentor_id;
        if (!mentorId) {
            const { rows: st } = await db.query('SELECT mentor_id FROM students WHERE id = $1', [student_id]);
            mentorId = st.length > 0 && st[0].mentor_id ? st[0].mentor_id : 1;
        }

        await db.query(`
            INSERT INTO meetings (mentor_id, student_id, meeting_date, agenda, discussion_notes, mentor_remarks, action_items, status)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        `, [
            mentorId,
            student_id,
            meeting_date || new Date().toISOString().slice(0, 10),
            agenda || 'Regular Mentoring Review',
            discussion_notes || '',
            mentor_remarks || '',
            action_items || '',
            status || 'Completed'
        ]);

        res.json({ success: true, message: 'Mentoring meeting recorded successfully.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.get('/api/assignments/:studentId', authenticateToken, async (req, res) => {
    try {
        const { rows } = await db.query(`
            SELECT a.*, mu.full_name AS guide_name 
            FROM assignments_projects a
            LEFT JOIN mentors m ON a.guide_mentor_id = m.id
            LEFT JOIN users mu ON m.user_id = mu.id
            WHERE a.student_id = $1
            ORDER BY a.submission_date DESC
        `, [req.params.studentId]);
        res.json({ success: true, assignments: rows });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.post('/api/assignments', authenticateToken, async (req, res) => {
    try {
        const { student_id, type, title, description, submission_date, grade_or_score, status } = req.body;
        await db.query(`
            INSERT INTO assignments_projects (student_id, type, title, description, submission_date, grade_or_score, status)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
        `, [
            student_id,
            type || 'mini_project',
            title,
            description || '',
            submission_date || new Date().toISOString().slice(0, 10),
            grade_or_score || 'Submitted',
            status || 'Submitted'
        ]);
        res.json({ success: true, message: 'Project/Assignment record logged successfully.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.post('/api/documents/upload', authenticateToken, upload.single('doc_file'), async (req, res) => {
    try {
        const { student_id, doc_type, title } = req.body;
        if (!req.file) {
            return res.status(400).json({ success: false, message: 'No file uploaded.' });
        }

        const filePath = `/uploads/${req.file.filename}`;
        await db.query(`
            INSERT INTO documents (student_id, doc_type, title, file_name, file_path, file_size)
            VALUES ($1, $2, $3, $4, $5, $6)
        `, [
            student_id,
            doc_type || 'marksheet',
            title || req.file.originalname,
            req.file.originalname,
            filePath,
            req.file.size
        ]);

        res.json({
            success: true,
            message: 'Document securely uploaded to repository.',
            file: { name: req.file.originalname, path: filePath, size: req.file.size }
        });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.get('/api/documents/:studentId', authenticateToken, async (req, res) => {
    try {
        const { rows } = await db.query('SELECT * FROM documents WHERE student_id = $1 ORDER BY uploaded_at DESC', [req.params.studentId]);
        res.json({ success: true, documents: rows });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// -------------------------------------------------------------
// 5. C ANALYTICS & PYTHON REPORT GENERATION
// -------------------------------------------------------------

app.get('/api/analytics/calculate/:studentId', authenticateToken, async (req, res) => {
    try {
        const studentId = req.params.studentId;

        const { rows: stRows } = await db.query(`
            SELECT s.*, u.full_name 
            FROM students s 
            JOIN users u ON s.user_id = u.id 
            WHERE s.id = $1
        `, [studentId]);

        if (stRows.length === 0) {
            return res.status(404).json({ success: false, message: 'Student not found.' });
        }
        const student = stRows[0];

        const { rows: academics } = await db.query('SELECT * FROM academic_records WHERE student_id = $1', [studentId]);
        const { rows: attendance } = await db.query('SELECT * FROM attendance_records WHERE student_id = $1', [studentId]);

        let inputLines = [`${student.full_name}|${student.roll_no}`];

        for (const sub of academics) {
            const att = attendance.find(a => a.subject_name.toLowerCase() === sub.subject_name.toLowerCase()) || {
                total_lectures: 40,
                attended_lectures: 30
            };
            inputLines.push(`${sub.subject_name}|${sub.subject_code}|${sub.credits || 4}|${sub.total_marks || 0}|${sub.max_marks || 100}|${att.total_lectures || 40}|${att.attended_lectures || 30}`);
        }

        const inputPayload = inputLines.join('\n');
        const cExecutablePath = path.join(__dirname, 'c_core', 'analytics_engine.exe');

        if (!fs.existsSync(cExecutablePath)) {
            return res.status(500).json({
                success: false,
                message: 'C Analytics Engine binary not found at c_core/analytics_engine.exe.'
            });
        }

        const child = spawn(cExecutablePath);
        let stdoutData = '';
        let stderrData = '';

        child.stdout.on('data', (chunk) => {
            stdoutData += chunk.toString();
        });

        child.stderr.on('data', (chunk) => {
            stderrData += chunk.toString();
        });

        child.on('close', async (code) => {
            if (code !== 0) {
                return res.status(500).json({ success: false, message: 'C Engine returned error', error: stderrData });
            }
            try {
                const analyticsResult = JSON.parse(stdoutData.trim());

                await db.query(`UPDATE students SET cgpa = $1, attendance_pct = $2 WHERE id = $3`, [
                    analyticsResult.sgpa,
                    analyticsResult.overall_attendance_pct,
                    studentId
                ]);

                res.json({
                    success: true,
                    analytics: analyticsResult
                });
            } catch (jsonErr) {
                res.status(500).json({
                    success: false,
                    message: 'Failed to parse C engine JSON output',
                    raw: stdoutData
                });
            }
        });

        child.stdin.write(inputPayload);
        child.stdin.end();

    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.get('/api/reports/dossier/:studentId', authenticateToken, (req, res) => {
    const studentId = req.params.studentId;
    const format = req.query.format === 'html' ? 'html' : 'json';
    const pyScript = path.join(__dirname, 'python_core', 'report_generator.py');

    const pythonCmd = 'python';
    const child = spawn(pythonCmd, [pyScript, studentId, format]);

    let stdout = '';
    let stderr = '';

    child.stdout.on('data', (data) => { stdout += data.toString(); });
    child.stderr.on('data', (data) => { stderr += data.toString(); });

    child.on('close', (code) => {
        if (code !== 0) {
            return res.status(500).json({ success: false, message: 'Python script error', error: stderr });
        }

        if (format === 'html') {
            const htmlPath = path.join(__dirname, `student_${studentId}_dossier.html`);
            if (fs.existsSync(htmlPath)) {
                return res.sendFile(htmlPath);
            }
        }

        try {
            const data = JSON.parse(stdout.trim());
            res.json({ success: true, data });
        } catch (e) {
            res.send(stdout);
        }
    });
});

// -------------------------------------------------------------
// 6. ADMIN MODULES & ALLOCATIONS
// -------------------------------------------------------------

app.get('/api/admin/mentors', authenticateToken, async (req, res) => {
    try {
        const { rows } = await db.query(`
            SELECT m.*, u.full_name, u.email, u.phone,
                   (SELECT COUNT(*) FROM students s WHERE s.mentor_id = m.id) AS mentee_count
            FROM mentors m
            JOIN users u ON m.user_id = u.id
            ORDER BY u.full_name ASC
        `);
        res.json({ success: true, mentors: rows });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});



app.get('/api/announcements', authenticateToken, async (req, res) => {
    try {
        const { rows } = await db.query(`
            SELECT a.*, u.full_name AS author_name 
            FROM announcements a 
            JOIN users u ON a.created_by_user_id = u.id 
            ORDER BY a.created_at DESC
        `);
        res.json({ success: true, announcements: rows });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.post('/api/announcements', authenticateToken, async (req, res) => {
    try {
        const { title, content, target_role } = req.body;
        if (!title || !content) {
            return res.status(400).json({ success: false, message: 'Title and content are required.' });
        }

        await db.query(`
            INSERT INTO announcements (created_by_user_id, title, content, target_role)
            VALUES ($1, $2, $3, $4)
        `, [req.user.id, title, content, target_role || 'all']);

        res.json({ success: true, message: 'Announcement broadcasted successfully.' });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

app.get('/api/reports/college-summary', authenticateToken, async (req, res) => {
    try {
        const [totalStudents, totalMentors, totalMeetings, criticalAlerts] = await Promise.all([
            db.query('SELECT COUNT(*) AS count FROM students'),
            db.query('SELECT COUNT(*) AS count FROM mentors'),
            db.query('SELECT COUNT(*) AS count FROM meetings'),
            db.query("SELECT COUNT(*) AS count FROM performance_alerts WHERE is_resolved = 0 AND severity IN ('High', 'Critical')")
        ]);

        res.json({
            success: true,
            summary: {
                total_students: totalStudents.rows[0].count || 0,
                total_mentors: totalMentors.rows[0].count || 0,
                total_meetings: totalMeetings.rows[0].count || 0,
                critical_alerts: criticalAlerts.rows[0].count || 0,
                database_engine: db.getDbType().toUpperCase()
            }
        });
    } catch (err) {
        res.status(500).json({ success: false, message: err.message });
    }
});

// Start Server
async function startServer() {
    await db.initDb();
    app.listen(PORT, () => {
        console.log(`====================================================`);
        console.log(`🚀 Smart Mentor-Mentee Management Server Running!`);
        console.log(`📍 Web URL: http://localhost:${PORT}`);
        console.log(`📁 Database Engine: ${db.getDbType().toUpperCase()}`);
        console.log(`⚡ C Analytics Core: Enabled (analytics_engine.exe)`);
        console.log(`🐍 Python Dossier Engine: Enabled (report_generator.py)`);
        console.log(`====================================================`);
    });
}

startServer().catch(err => {
    console.error('Failed to start server:', err);
});
