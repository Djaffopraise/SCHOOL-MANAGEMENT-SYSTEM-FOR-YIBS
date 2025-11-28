const express = require("express");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const mysql = require("mysql2");
require("dotenv").config();

const app = express();
app.use(express.json());
app.use(cors());

// DB Connection
const db = mysql.createConnection({
    host: "localhost",
    user: "root",
    password: "",
    database: "school_system"
});

db.connect(err => {
    if (err) throw err;
    console.log("MySQL Connected!");
});

// Register
app.post("/register", async (req, res) => {
    const { name, email, password, role } = req.body;

    const hashedPassword = await bcrypt.hash(password, 10);

    db.query(
        "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
        [name, email, hashedPassword, role || "student"],
        (err) => {
            if (err) return res.status(400).json({ message: "Email already exists." });
            res.json({ message: "User registered successfully!" });
        }
    );
});

// Login
app.post("/login", (req, res) => {
    const { email, password } = req.body;

    db.query("SELECT * FROM users WHERE email = ?", [email], async (err, data) => {
        if (err || data.length === 0) return res.status(400).json({ message: "User not found" });

        const user = data[0];
        const match = await bcrypt.compare(password, user.password);

        if (!match) return res.status(400).json({ message: "Invalid password" });

        const token = jwt.sign({ id: user.id, role: user.role }, "secret123", { expiresIn: "1d" });

        res.json({ message: "Login success!", token, user });
    });
});

// Protected route Example
app.get("/dashboard", (req, res) => {
    const token = req.headers.authorization?.split(" ")[1];

    if (!token) return res.status(403).json({ message: "No token" });

    jwt.verify(token, "secret123", (err, user) => {
        if (err) return res.status(403).json({ message: "Invalid token" });
        res.json({ message: "Dashboard data", user });
    });
});

app.listen(5000, () => console.log("Server running on port 5000"));
