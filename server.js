
const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const pdfParse = require("pdf-parse");
const mammoth = require("mammoth");
require("dotenv").config();

const app = express();

app.use(helmet({ crossOriginResourcePolicy: false }));
app.use(cors());
app.use(express.json({ limit: "5mb" }));
app.use(rateLimit({ windowMs: 15 * 60 * 1000, max: 200 }));

const PORT = process.env.PORT || 5000;
const MONGO_URI = process.env.MONGO_URI || "mongodb://127.0.0.1:27017/careermatch";
const JWT_SECRET = process.env.JWT_SECRET || "careermatch_development_secret_change_this";

// DATABASE

const userSchema = new mongoose.Schema({
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true },
  password: { type: String, required: true },
  education: { type: String, default: "" },
  skills: { type: [String], default: [] }
}, { timestamps: true });

const reportSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  fileName: String,
  score: Number,
  breakdown: Object,
  foundSkills: [String],
  missingSections: [String],
  suggestions: [String],
  jobMatch: Number,
  detailedAnalysis: Object
}, { timestamps: true });

const roadmapSchema = new mongoose.Schema({
  userId: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
  title: String,
  completedTasks: { type: [String], default: [] }
}, { timestamps: true });

const User = mongoose.model("User", userSchema);
const Report = mongoose.model("Report", reportSchema);
const Roadmap = mongoose.model("Roadmap", roadmapSchema);

// AUTHENTICATION

function createToken(user) {
  return jwt.sign(
    { id: user._id, email: user.email },
    JWT_SECRET,
    { expiresIn: "7d" }
  );
}

function authenticate(req, res, next) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith("Bearer ")) {
    return res.status(401).json({ message: "Please login first." });
  }
  try {
    req.user = jwt.verify(header.split(" ")[1], JWT_SECRET);
    next();
  } catch {
    return res.status(401).json({ message: "Invalid or expired login." });
  }
}

// BASIC ROUTES

app.get("/", (req, res) => {
  res.json({ message: "CareerMatch Backend is running!", status: "Online" });
});

app.get("/api/health", (req, res) => {
  res.json({ status: "OK", database: mongoose.connection.readyState });
});

// REGISTER

app.post("/api/auth/register", async (req, res) => {
  try {
    const { name, email, password } = req.body;
    if (!name || !email || !password) {
      return res.status(400).json({ message: "Name, email and password are required." });
    }
    if (password.length < 6) {
      return res.status(400).json({ message: "Password must contain at least 6 characters." });
    }
    const cleanEmail = email.toLowerCase().trim();
    if (await User.findOne({ email: cleanEmail })) {
      return res.status(409).json({ message: "This email is already registered." });
    }
    const hashedPassword = await bcrypt.hash(password, 12);
    const user = await User.create({ name, email: cleanEmail, password: hashedPassword });
    res.status(201).json({
      message: "Registration successful!",
      token: createToken(user),
      user: { id: user._id, name: user.name, email: user.email }
    });
  } catch (error) {
    res.status(500).json({ message: "Registration failed." });
  }
});

// LOGIN

app.post("/api/auth/login", async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) {
      return res.status(400).json({ message: "Email and password are required." });
    }
    const user = await User.findOne({ email: email.toLowerCase().trim() });
    if (!user || !(await bcrypt.compare(password, user.password))) {
      return res.status(401).json({ message: "Incorrect email or password." });
    }
    res.json({
      message: "Login successful!",
      token: createToken(user),
      user: {
        id: user._id,
        name: user.name,
        email: user.email,
        education: user.education,
        skills: user.skills
      }
    });
  } catch {
    res.status(500).json({ message: "Login failed." });
  }
});

// PROFILE

app.get("/api/auth/me", authenticate, async (req, res) => {
  try {
    const user = await User.findById(req.user.id).select("-password");
    if (!user) return res.status(404).json({ message: "User not found." });
    res.json({ user });
  } catch {
    res.status(500).json({ message: "Could not load profile." });
  }
});

app.put("/api/profile", authenticate, async (req, res) => {
  try {
    const { name, education, skills } = req.body;
    const user = await User.findByIdAndUpdate(
      req.user.id,
      {
        ...(name !== undefined && { name }),
        ...(education !== undefined && { education }),
        ...(Array.isArray(skills) && { skills })
      },
      { new: true, runValidators: true }
    ).select("-password");
    res.json({ message: "Profile updated.", user });
  } catch {
    res.status(500).json({ message: "Profile update failed." });
  }
});

// ADVANCED ATS RESUME ANALYZER

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = [
      "application/pdf",
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
      "text/plain"
    ];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error("Only PDF, DOCX and TXT files are allowed."));
  }
});

const skillList = [
  "HTML", "CSS", "JavaScript", "React", "Angular", "Node.js",
  "Express", "MongoDB", "MySQL", "Python", "Java", "C++",
  "C", "PHP", "SQL", "Git", "GitHub", "Machine Learning",
  "Data Analysis", "Power BI", "Excel", "Communication",
  "Leadership", "Problem Solving", "Teamwork", "AWS",
  "Cloud Computing", "Cybersecurity", "Data Structures",
  "REST API", "Bootstrap", "TypeScript", "Django",
  "Spring Boot", "PostgreSQL", "Docker", "Linux", "Figma",
  "Project Management", "Agile", "Testing", "Jira"
];

function escapeRegex(value) {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function containsTerm(text, term) {
  return new RegExp("(^|[^a-z0-9+#])" + escapeRegex(term.toLowerCase()) + "($|[^a-z0-9+#])", "i").test(text);
}

function analyzeResume(resumeText, jobDescription = "", requiredExperience = 0, requiredEducation = "") {
  const text = resumeText.toLowerCase();
  const jd = jobDescription.toLowerCase();

  // Resume sections
  const sections = {
    contact: /email|phone|mobile|contact/.test(text),
    summary: /summary|objective|profile|career objective/.test(text),
    education: /education|qualification|university|college|degree/.test(text),
    experience: /experience|employment|internship|work history/.test(text),
    skills: /skills|technical skills|key skills/.test(text),
    projects: /projects|project experience/.test(text)
  };

  const sectionWeights = {
    contact: 5,
    summary: 5,
    education: 10,
    experience: 10,
    skills: 10,
    projects: 10
  };

  let sectionScore = 0;
  const missingSections = [];

  Object.keys(sections).forEach(key => {
    if (sections[key]) sectionScore += sectionWeights[key];
    else missingSections.push(key);
  });

  // Skill matching
  const foundSkills = skillList.filter(skill => containsTerm(text, skill));
  const requiredSkills = skillList.filter(skill => jd && containsTerm(jd, skill));
  const matchedSkills = requiredSkills.filter(skill => foundSkills.includes(skill));
  const missingSkills = requiredSkills.filter(skill => !foundSkills.includes(skill));

  const skillMatch = requiredSkills.length
    ? Math.round((matchedSkills.length / requiredSkills.length) * 100)
    : Math.min(100, foundSkills.length * 10);

  // Job description keyword matching
  const stopWords = new Set([
    "the", "and", "for", "with", "you", "your", "are", "our",
    "this", "that", "will", "have", "has", "from", "who",
    "job", "role", "work", "must", "should", "able", "their",
    "years", "year", "using", "good", "strong", "ability"
  ]);

  const keywords = jd.match(/\b[a-z][a-z0-9+#.-]{2,}\b/g) || [];
  const uniqueKeywords = [...new Set(keywords)]
    .filter(word => !stopWords.has(word));

  const matchedKeywords = uniqueKeywords.filter(word =>
    containsTerm(text, word)
  );

  const missingKeywords = uniqueKeywords.filter(word =>
    !containsTerm(text, word)
  );

  const keywordMatch = uniqueKeywords.length
    ? Math.round((matchedKeywords.length / uniqueKeywords.length) * 100)
    : 0;

  // Resume length and action words
  const wordCount = resumeText.trim().split(/\s+/).filter(Boolean).length;
  const lengthScore = wordCount >= 150 && wordCount <= 1000 ? 10 :
    wordCount >= 80 && wordCount < 150 ? 6 :
    wordCount > 1000 ? 7 : 3;

  const actionWords = [
    "developed", "created", "managed", "designed",
    "implemented", "improved", "built", "led",
    "analyzed", "achieved", "delivered", "optimized"
  ];

  const actionCount = actionWords.filter(word => text.includes(word)).length;
  const impactScore = Math.min(10, actionCount * 2);

  // Experience comparison (basic text-based estimate)
  const expMatch = resumeText.match(/(\d+(?:\.\d+)?)\s*\+?\s*years?/i);
  const actualExperience = expMatch ? Number(expMatch[1]) : 0;
  const experienceMatch = requiredExperience > 0
    ? Math.min(100, Math.round((actualExperience / requiredExperience) * 100))
    : (sections.experience ? 100 : 0);

  // Education comparison
  const educationMatch = requiredEducation
    ? text.includes(requiredEducation.toLowerCase()) ? 100 : 0
    : (sections.education ? 100 : 0);

  // Weighted overall score
  const score = Math.round(
    sectionScore * 0.35 +
    skillMatch * 0.25 +
    keywordMatch * 0.20 +
    experienceMatch * 0.10 +
    educationMatch * 0.10
  );

  let recommendation = "Low Match";
  if (score >= 75) recommendation = "Strong Match";
  else if (score >= 50) recommendation = "Moderate Match";

  const suggestions = [];
  if (missingSections.length) suggestions.push("Add missing resume sections: " + missingSections.join(", "));
  if (missingSkills.length) suggestions.push("Consider adding relevant skills if you genuinely possess them: " + missingSkills.join(", "));
  if (missingKeywords.length) suggestions.push("Review missing job-description keywords: " + missingKeywords.slice(0, 15).join(", "));
  if (wordCount < 150) suggestions.push("Add more relevant details to your resume.");
  if (actionCount < 3) suggestions.push("Use action verbs to describe your work and achievements.");
  if (!suggestions.length) suggestions.push("Resume structure looks good. Add measurable achievements where possible.");

  return {
    score,
    recommendation,
    breakdown: {
      sections: sectionScore,
      skills: skillMatch,
      keywords: keywordMatch,
      experience: experienceMatch,
      education: educationMatch,
      length: lengthScore,
      impact: impactScore
    },
    foundSkills,
    matchedSkills,
    missingSkills,
    matchedKeywords,
    missingKeywords: missingKeywords.slice(0, 30),
    missingSections,
    suggestions,
    wordCount,
    jobMatch: keywordMatch,
    experienceDetails: {
      requiredYears: requiredExperience,
      detectedYears: actualExperience
    },
    educationDetails: {
      required: requiredEducation || "Not specified",
      matched: educationMatch === 100
    }
  };
}

async function extractResumeText(file) {
  if (!file) return "";
  if (file.mimetype === "application/pdf") {
    const result = await pdfParse(file.buffer);
    return result.text || "";
  }
  if (file.mimetype === "application/vnd.openxmlformats-officedocument.wordprocessingml.document") {
    const result = await mammoth.extractRawText({ buffer: file.buffer });
    return result.value || "";
  }
  return file.buffer.toString("utf8");
}

app.post("/api/resume/analyze", authenticate, upload.single("resume"), async (req, res) => {
  try {
    let resumeText = req.body.resumeText || "";
    if (req.file) resumeText = await extractResumeText(req.file);

    if (!resumeText.trim()) {
      return res.status(400).json({ message: "Please upload a resume or paste resume text." });
    }

    const requiredExperience = Math.max(0, Number(req.body.requiredExperience) || 0);
    const requiredEducation = req.body.requiredEducation || "";

    const result = analyzeResume(
      resumeText,
      req.body.jobDescription || "",
      requiredExperience,
      requiredEducation
    );

    const report = await Report.create({
      userId: req.user.id,
      fileName: req.file ? req.file.originalname : "Pasted Resume",
      ...result,
      detailedAnalysis: {
        matchedSkills: result.matchedSkills,
        missingSkills: result.missingSkills,
        matchedKeywords: result.matchedKeywords,
        missingKeywords: result.missingKeywords,
        experienceDetails: result.experienceDetails,
        educationDetails: result.educationDetails
      }
    });

    res.json({
      message: "Advanced ATS analysis completed.",
      reportId: report._id,
      result
    });
  } catch (error) {
    res.status(500).json({ message: error.message || "Resume analysis failed." });
  }
});

// REPORTS

app.get("/api/reports", authenticate, async (req, res) => {
  try {
    const reports = await Report.find({ userId: req.user.id }).sort({ createdAt: -1 });
    res.json({ reports });
  } catch {
    res.status(500).json({ message: "Could not load reports." });
  }
});

app.delete("/api/reports/:id", authenticate, async (req, res) => {
  try {
    const report = await Report.findOneAndDelete({
      _id: req.params.id,
      userId: req.user.id
    });
    if (!report) return res.status(404).json({ message: "Report not found." });
    res.json({ message: "Report deleted successfully." });
  } catch {
    res.status(500).json({ message: "Could not delete report." });
  }
});

// CAREER RECOMMENDATIONS

const careers = [
  { title: "Frontend Developer", skills: ["HTML", "CSS", "JavaScript", "React"], description: "Build responsive and interactive websites." },
  { title: "Backend Developer", skills: ["Node.js", "Express", "MongoDB", "SQL"], description: "Build server-side applications and APIs." },
  { title: "Data Analyst", skills: ["Python", "SQL", "Excel", "Power BI", "Data Analysis"], description: "Analyze data and create useful business insights." },
  { title: "Java Developer", skills: ["Java", "SQL", "Data Structures", "REST API"], description: "Develop applications using Java technologies." },
  { title: "Cybersecurity Analyst", skills: ["Cybersecurity", "Networking", "Python", "Linux"], description: "Help protect systems, networks and information." },
  { title: "Machine Learning Engineer", skills: ["Python", "Machine Learning", "Data Analysis", "SQL"], description: "Develop data-driven machine learning solutions." }
];

app.post("/api/careers/recommend", authenticate, (req, res) => {
  const userSkills = (req.body.skills || []).map(s => s.toLowerCase());
  const recommendations = careers.map(career => {
    const matched = career.skills.filter(skill => userSkills.includes(skill.toLowerCase()));
    return {
      ...career,
      matchedSkills: matched,
      matchPercentage: Math.round((matched.length / career.skills.length) * 100),
      missingSkills: career.skills.filter(skill => !matched.includes(skill))
    };
  }).sort((a, b) => b.matchPercentage - a.matchPercentage);
  res.json({ recommendations });
});

// SKILL GAP

app.post("/api/skills/gap", authenticate, (req, res) => {
  const currentSkills = (req.body.skills || []).map(s => s.toLowerCase());
  const target = careers.find(c => c.title.toLowerCase() === String(req.body.targetCareer || "").toLowerCase());
  if (!target) return res.status(404).json({ message: "Career not found." });
  const matched = target.skills.filter(skill => currentSkills.includes(skill.toLowerCase()));
  const missing = target.skills.filter(skill => !currentSkills.includes(skill.toLowerCase()));
  res.json({
    targetCareer: target.title,
    currentSkills: matched,
    missingSkills: missing,
    matchPercentage: Math.round((matched.length / target.skills.length) * 100)
  });
});

// ROADMAP

app.get("/api/roadmap", authenticate, async (req, res) => {
  try {
    res.json({ roadmaps: await Roadmap.find({ userId: req.user.id }) });
  } catch {
    res.status(500).json({ message: "Could not load roadmap." });
  }
});

app.post("/api/roadmap", authenticate, async (req, res) => {
  try {
    const { title, completedTasks } = req.body;
    if (!title) return res.status(400).json({ message: "Roadmap title is required." });
    const roadmap = await Roadmap.create({
      userId: req.user.id,
      title,
      completedTasks: completedTasks || []
    });
    res.status(201).json({ message: "Roadmap saved.", roadmap });
  } catch {
    res.status(500).json({ message: "Could not save roadmap." });
  }
});

app.put("/api/roadmap/:id", authenticate, async (req, res) => {
  try {
    const roadmap = await Roadmap.findOneAndUpdate(
      { _id: req.params.id, userId: req.user.id },
      { completedTasks: req.body.completedTasks || [] },
      { new: true }
    );
    if (!roadmap) return res.status(404).json({ message: "Roadmap not found." });
    res.json({ message: "Roadmap updated.", roadmap });
  } catch {
    res.status(500).json({ message: "Could not update roadmap." });
  }
});

// ERROR HANDLING

app.use((err, req, res, next) => {
  if (err instanceof multer.MulterError) {
    return res.status(400).json({
      message: err.code === "LIMIT_FILE_SIZE" ? "File size must be below 5MB." : err.message
    });
  }
  res.status(400).json({ message: err.message || "Something went wrong." });
});

// START SERVER

mongoose.connect(MONGO_URI)
  .then(() => {
    console.log("MongoDB connected successfully!");
    app.listen(PORT, () => {
      console.log(`CareerMatch server running on port ${PORT}`);
    });
  })
  .catch(error => {
    console.error("MongoDB connection failed:", error.message);
  });
