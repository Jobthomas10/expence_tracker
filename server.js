require("dotenv").config();
const path = require("path");
console.log("🔥 NEW SERVER FILE RUNNING");
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer");
const { OAuth2Client } = require("google-auth-library");
const User = require("./models/User");
const Expense = require("./models/Expense");

const app = express();
app.use(express.json());
app.use(cors());

// Serve static files from the current directory
app.use(express.static('.'));

// JWT Secret Key
const JWT_SECRET = process.env.JWT_SECRET;
const GMAIL_USER = process.env.GMAIL_USER;
const GMAIL_APP_PASSWORD = process.env.GMAIL_APP_PASSWORD;
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID;
const googleClient = new OAuth2Client(GOOGLE_CLIENT_ID);

const mailTransporter = (GMAIL_USER && GMAIL_APP_PASSWORD)
  ? nodemailer.createTransport({
      service: "gmail",
      auth: {
        user: GMAIL_USER,
        pass: GMAIL_APP_PASSWORD
      }
    })
  : null;

const isGmailAddress = (email = "") => /^[a-zA-Z0-9._%+-]+@gmail\.com$/i.test(email.trim());

const sendLoginEmail = async (toEmail, username) => {
  if (!mailTransporter) {
    console.log("ℹ️ Gmail notification skipped: missing GMAIL_USER/GMAIL_APP_PASSWORD");
    return;
  }

  const loginTime = new Date().toLocaleString("en-IN", {
    dateStyle: "medium",
    timeStyle: "short"
  });

  await mailTransporter.sendMail({
    from: GMAIL_USER,
    to: toEmail,
    subject: "Expense Tracker Login Alert",
    text: `Hi ${username || "User"},\n\nYour Expense Tracker account was just logged in at ${loginTime}.\n\nIf this was not you, please change your password immediately.\n\n- Expense Tracker`
  });
};

// Middleware to verify JWT token
const authenticateToken = (req, res, next) => {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1];

  if (!token) return res.status(401).json({ error: 'Access token required' });

  jwt.verify(token, JWT_SECRET, (err, user) => {
    if (err) return res.status(403).json({ error: 'Invalid token' });
    req.user = user;
    next();
  });
};
app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/config", (req, res) => {
  res.json({
    googleClientId: GOOGLE_CLIENT_ID || ""
  });
});

// ✅ USER REGISTRATION
app.post("/register", async (req, res) => {
  try {
    const { username, email, password } = req.body;
    const normalizedEmail = (email || "").trim().toLowerCase();

    if (!isGmailAddress(normalizedEmail)) {
      return res.status(400).json({ error: "Only Google Gmail addresses are allowed" });
    }

    // Check if user already exists
    const existingUser = await User.findOne({ $or: [{ email: normalizedEmail }, { username }] });
    if (existingUser) {
      return res.status(400).json({ error: "User already exists" });
    }

    // Hash password
    const hashedPassword = await bcrypt.hash(password, 10);

    // Create user
    const user = new User({ username, email: normalizedEmail, password: hashedPassword });
    await user.save();

    res.json({ message: "User registered successfully" });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ✅ USER LOGIN
app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    const normalizedEmail = (email || "").trim().toLowerCase();

    if (!isGmailAddress(normalizedEmail)) {
      return res.status(400).json({ error: "Login allowed only with Google Gmail addresses" });
    }

    // Find user
    const user = await User.findOne({ email: normalizedEmail });
    if (!user) {
      return res.status(400).json({ error: "User not found" });
    }

    // Check password
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(400).json({ error: "Invalid password" });
    }

    // Create JWT token
    const token = jwt.sign(
      { userId: user._id, username: user.username },
      JWT_SECRET,
      { expiresIn: '24h' }
    );

    try {
      await sendLoginEmail(user.email, user.username);
    } catch (mailError) {
      console.log("⚠️ Login email failed:", mailError.message);
    }

    res.json({ token, user: { id: user._id, username: user.username, email: user.email } });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ✅ GOOGLE LOGIN (Sign in with Google)
app.post("/auth/google", async (req, res) => {
  try {
    if (!GOOGLE_CLIENT_ID) {
      return res.status(500).json({ error: "Google login not configured on server" });
    }

    const { credential } = req.body;
    if (!credential) {
      return res.status(400).json({ error: "Google credential is required" });
    }

    const ticket = await googleClient.verifyIdToken({
      idToken: credential,
      audience: GOOGLE_CLIENT_ID
    });

    const payload = ticket.getPayload();
    const email = (payload?.email || "").trim().toLowerCase();
    const username = (payload?.name || email.split("@")[0] || "Google User").trim();

    if (!payload?.email_verified) {
      return res.status(400).json({ error: "Google email is not verified" });
    }

    if (!isGmailAddress(email)) {
      return res.status(400).json({ error: "Only Google Gmail addresses are allowed" });
    }

    let user = await User.findOne({ email });
    if (!user) {
      const randomPassword = await bcrypt.hash(`${email}-${Date.now()}`, 10);
      user = new User({ username, email, password: randomPassword });
      await user.save();
    }

    const token = jwt.sign(
      { userId: user._id, username: user.username },
      JWT_SECRET,
      { expiresIn: "24h" }
    );

    try {
      await sendLoginEmail(user.email, user.username);
    } catch (mailError) {
      console.log("⚠️ Login email failed:", mailError.message);
    }

    res.json({ token, user: { id: user._id, username: user.username, email: user.email } });
  } catch (err) {
    console.log("Google auth error:", err.message);
    res.status(401).json({ error: "Google authentication failed" });
  }
});

// ✅ MongoDB Connection (keep as it is)
mongoose.connect(process.env.MONGO_URI)
.then(() =>{

 console.log("✅ MongoDB Connected");

 app.listen(3000, () => {
  console.log("🚀 Server running on port 3000");
 });
})
.catch(err => console.log("❌ Error:", err));

app.get("/create-user", async (req, res) => {
  const user = new User({
    username: "job",
    email: "job@gmail.com",
    password: await bcrypt.hash("123456", 10)
  });

  await user.save();
  res.send("User created");
});
// ✅ ADD EXPENSE
app.post("/add-expense", authenticateToken, async (req, res) => {
  console.log("📩 Request received:", req.body);
  try {
    const expense = new Expense({
      ...req.body,
      userId: req.user.userId
    });
    await expense.save();
    res.json(expense);
  } catch (err) {
    res.status(500).send(err);
  }
});


// ✅ GET ALL EXPENSES
app.get("/all", authenticateToken, async (req, res) => {
  try {
    const data = await Expense.find({ userId: req.user.userId });
    res.json(data);
  } catch (err) {
    res.status(500).send(err);
  }
});

// ✅ CLEAR ALL EXPENSES
app.delete("/clear", authenticateToken, async (req, res) => {
  try {
    await Expense.deleteMany({ userId: req.user.userId });
    res.send("All expenses cleared");
  } catch (err) {
    res.status(500).send(err);
  }
});

// ✅ DELETE SINGLE EXPENSE
app.delete("/delete/:id", authenticateToken, async (req, res) => {
  try {
    const expense = await Expense.findOneAndDelete({ _id: req.params.id, userId: req.user.userId });
    if (!expense) return res.status(404).json({ error: "Expense not found" });
    res.send("Expense deleted");
  } catch (err) {
    res.status(500).send(err);
  }
});

// ✅ GET BUDGET
app.get("/budget", authenticateToken, async (req, res) => {
  try {
    const user = await User.findById(req.user.userId);
    res.json({ budget: user.budget || 0 });
  } catch (err) {
    res.status(500).send(err);
  }
});

// ✅ SET BUDGET
app.post("/budget", authenticateToken, async (req, res) => {
  try {
    const { budget } = req.body;
    if (!budget || isNaN(budget) || budget < 0) {
      return res.status(400).json({ error: "Invalid budget amount" });
    }
    await User.findByIdAndUpdate(req.user.userId, { budget: parseFloat(budget) });
    res.json({ message: "Budget updated" });
  } catch (err) {
    console.log("Budget update error:", err);
    res.status(500).json({ error: "Failed to update budget" });
  }
});


