import "dotenv/config";
import express from "express";
import mongoose from "mongoose";
import cors from "cors";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
const app = express();
app.use(cors({ origin: process.env.CLIENT_URL?.split(",") || true }));
app.use(express.json({ limit: "2mb" }));
const { Schema } = mongoose;
const User = mongoose.model(
  "User",
  new Schema(
    {
      name: { type: String, required: true },
      email: { type: String, required: true, unique: true, lowercase: true },
      password: { type: String, required: true, select: false },
      role: { type: String, enum: ["farmer", "admin"], default: "farmer" },
    },
    { timestamps: true },
  ),
);
const Crop = mongoose.model(
  "Crop",
  new Schema(
    {
      name: { type: String, required: true },
      hindi: String,
      season: String,
      duration: String,
      water: String,
      soil: String,
      temperature: String,
      tip: String,
    },
    { timestamps: true },
  ),
);
const Product = mongoose.model(
  "Product",
  new Schema(
    {
      name: { type: String, required: true },
      category: String,
      description: String,
      price: { type: Number, required: true, min: 0 },
      unit: String,
      seller: String,
      stock: { type: Number, default: 100, min: 0 },
      active: { type: Boolean, default: true },
    },
    { timestamps: true },
  ),
);
const Order = mongoose.model(
  "Order",
  new Schema(
    {
      user: { type: Schema.Types.ObjectId, ref: "User", required: true },
      items: [
        {
          product: { type: Schema.Types.ObjectId, ref: "Product" },
          name: String,
          price: Number,
          qty: Number,
        },
      ],
      total: Number,
      status: { type: String, default: "Placed" },
    },
    { timestamps: true },
  ),
);
const Enquiry = mongoose.model(
  "Enquiry",
  new Schema(
    {
      name: { type: String, required: true },
      phone: { type: String, required: true },
      crop: String,
      area: String,
      message: String,
    },
    { timestamps: true },
  ),
);
const Scheme = mongoose.model(
  "Scheme",
  new Schema(
    { name: String, category: String, description: String, url: String },
    { timestamps: true },
  ),
);
const wrap = (fn) => (req, res, next) =>
  Promise.resolve(fn(req, res, next)).catch(next);
const auth = wrap(async (req, res, next) => {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/, "");
  if (!token) return res.status(401).json({ message: "Please sign in first" });
  try {
    const p = jwt.verify(token, process.env.JWT_SECRET);
    req.user = await User.findById(p.id);
    if (!req.user)
      return res.status(401).json({ message: "Account not found" });
    next();
  } catch {
    return res.status(401).json({ message: "Session expired. Sign in again" });
  }
});
const admin = (req, res, next) =>
  req.user?.role === "admin"
    ? next()
    : res.status(403).json({ message: "Admin access required" });
const token = (u) =>
  jwt.sign({ id: u._id }, process.env.JWT_SECRET, { expiresIn: "7d" });
app.get("/api/health", (req, res) =>
  res.json({
    status: "ok",
    database:
      mongoose.connection.readyState === 1 ? "connected" : "disconnected",
  }),
);
app.post(
  "/api/auth/register",
  wrap(async (req, res) => {
    const { name, email, password } = req.body;
    if (!name || !email || !password || password.length < 8)
      return res
        .status(400)
        .json({
          message:
            "Name, email and password (minimum 8 characters) are required",
        });
    if (await User.exists({ email: email.toLowerCase() }))
      return res.status(409).json({ message: "Email already registered" });
    const u = await User.create({
      name,
      email,
      password: await bcrypt.hash(password, 12),
    });
    res
      .status(201)
      .json({
        token: token(u),
        user: { id: u._id, name: u.name, email: u.email, role: u.role },
      });
  }),
);
app.post(
  "/api/auth/login",
  wrap(async (req, res) => {
    const u = await User.findOne({
      email: req.body.email?.toLowerCase(),
    }).select("+password");
    if (!u || !(await bcrypt.compare(req.body.password || "", u.password)))
      return res.status(401).json({ message: "Invalid email or password" });
    res.json({
      token: token(u),
      user: { id: u._id, name: u.name, email: u.email, role: u.role },
    });
  }),
);
app.get("/api/auth/me", auth, (req, res) =>
  res.json({
    user: {
      id: req.user._id,
      name: req.user.name,
      email: req.user.email,
      role: req.user.role,
    },
  }),
);
app.get(
  "/api/crops",
  wrap(async (req, res) => {
    const q = {};
    if (req.query.season && req.query.season !== "All")
      q.season = new RegExp(req.query.season, "i");
    if (req.query.search)
      q.$or = [
        { name: new RegExp(req.query.search, "i") },
        { hindi: new RegExp(req.query.search, "i") },
      ];
    res.json(await Crop.find(q).sort({ name: 1 }));
  }),
);
app.post(
  "/api/crops",
  auth,
  admin,
  wrap(async (req, res) => res.status(201).json(await Crop.create(req.body))),
);
app.put(
  "/api/crops/:id",
  auth,
  admin,
  wrap(async (req, res) => {
    const x = await Crop.findByIdAndUpdate(req.params.id, req.body, {
      new: true,
      runValidators: true,
    });
    if (!x) return res.status(404).json({ message: "Crop not found" });
    res.json(x);
  }),
);
app.delete(
  "/api/crops/:id",
  auth,
  admin,
  wrap(async (req, res) => {
    const x = await Crop.findByIdAndDelete(req.params.id);
    if (!x) return res.status(404).json({ message: "Crop not found" });
    res.json({ message: "Deleted" });
  }),
);
app.get(
  "/api/products",
  wrap(async (req, res) =>
    res.json(await Product.find({ active: true }).sort({ createdAt: -1 })),
  ),
);
app.post(
  "/api/products",
  auth,
  admin,
  wrap(async (req, res) =>
    res.status(201).json(await Product.create(req.body)),
  ),
);
app.put(
  "/api/products/:id",
  auth,
  admin,
  wrap(async (req, res) => {
    const x = await Product.findByIdAndUpdate(req.params.id, req.body, {
      new: true,
      runValidators: true,
    });
    if (!x) return res.status(404).json({ message: "Product not found" });
    res.json(x);
  }),
);
app.delete(
  "/api/products/:id",
  auth,
  admin,
  wrap(async (req, res) => {
    await Product.findByIdAndUpdate(req.params.id, { active: false });
    res.json({ message: "Product deactivated" });
  }),
);
app.get(
  "/api/schemes",
  wrap(async (req, res) => res.json(await Scheme.find().sort({ name: 1 }))),
);
app.post(
  "/api/enquiries",
  wrap(async (req, res) => {
    const { name, phone, crop, area, message } = req.body;
    if (!name || !/^[0-9]{10}$/.test(phone || ""))
      return res
        .status(400)
        .json({ message: "Enter name and a valid 10-digit mobile number" });
    const e = await Enquiry.create({ name, phone, crop, area, message });
    res.status(201).json({ message: "Enquiry submitted", id: e._id });
  }),
);
app.get(
  "/api/enquiries",
  auth,
  admin,
  wrap(async (req, res) =>
    res.json(await Enquiry.find().sort({ createdAt: -1 })),
  ),
);
app.post(
  "/api/orders",
  auth,
  wrap(async (req, res) => {
    const { items } = req.body;
    if (!Array.isArray(items) || !items.length)
      return res.status(400).json({ message: "Cart is empty" });
    let total = 0,
      lines = [];
    for (const it of items) {
      const p = await Product.findOne({ _id: it.product, active: true });
      const qty = Number(it.qty);
      if (!p || !Number.isInteger(qty) || qty < 1 || qty > p.stock)
        return res
          .status(400)
          .json({
            message: `Invalid item or stock for ${p?.name || "product"}`,
          });
      total += p.price * qty;
      lines.push({ product: p._id, name: p.name, price: p.price, qty });
    }
    const o = await Order.create({ user: req.user._id, items: lines, total });
    res.status(201).json(o);
  }),
);
app.get(
  "/api/orders/mine",
  auth,
  wrap(async (req, res) =>
    res.json(await Order.find({ user: req.user._id }).sort({ createdAt: -1 })),
  ),
);
app.get(
  "/api/orders",
  auth,
  admin,
  wrap(async (req, res) =>
    res.json(
      await Order.find().populate("user", "name email").sort({ createdAt: -1 }),
    ),
  ),
);
app.patch(
  "/api/orders/:id/status",
  auth,
  admin,
  wrap(async (req, res) => {
    if (
      !["Placed", "Confirmed", "Shipped", "Delivered", "Cancelled"].includes(
        req.body.status,
      )
    )
      return res.status(400).json({ message: "Invalid status" });
    const o = await Order.findByIdAndUpdate(
      req.params.id,
      { status: req.body.status },
      { new: true },
    );
    if (!o) return res.status(404).json({ message: "Order not found" });
    res.json(o);
  }),
);
app.get(
  "/api/weather",
  wrap(async (req, res) => {
    if (!process.env.OPENWEATHER_API_KEY)
      return res
        .status(503)
        .json({
          message:
            "Live weather is not configured. Add OPENWEATHER_API_KEY to .env.",
        });
    const city = req.query.city || "Indore";
    const r = await fetch(
      `https://api.openweathermap.org/data/2.5/weather?q=${encodeURIComponent(city)}&appid=${process.env.OPENWEATHER_API_KEY}&units=metric`,
    );
    const d = await r.json();
    if (!r.ok)
      return res
        .status(r.status)
        .json({ message: d.message || "Weather service error" });
    res.json({
      city: d.name,
      country: d.sys.country,
      temp: d.main.temp,
      feelsLike: d.main.feels_like,
      humidity: d.main.humidity,
      wind: d.wind.speed,
      description: d.weather?.[0]?.description,
      icon: d.weather?.[0]?.icon,
    });
  }),
);
app.use((err, req, res, next) => {
  console.error(err);
  if (err.code === 11000)
    return res.status(409).json({ message: "Duplicate record" });
  if (err.name === "ValidationError")
    return res.status(400).json({ message: err.message });
  if (err.name === "CastError")
    return res.status(400).json({ message: "Invalid record ID" });
  res
    .status(500)
    .json({
      message:
        process.env.NODE_ENV === "production" ? "Server error" : err.message,
    });
});
async function seed() {
  if (!(await Crop.countDocuments()))
    await Crop.insertMany([
      {
        name: "Wheat",
        hindi: "गेहूँ",
        season: "Rabi",
        duration: "110–130 days",
        water: "Moderate",
        soil: "Loamy, well-drained",
        temperature: "10–25°C",
        tip: "Sow in a timely window; avoid waterlogging.",
      },
      {
        name: "Rice",
        hindi: "धान",
        season: "Kharif",
        duration: "120–150 days",
        water: "High",
        soil: "Clayey / alluvial",
        temperature: "20–35°C",
        tip: "Monitor water levels and scout for pests.",
      },
      {
        name: "Soybean",
        hindi: "सोयाबीन",
        season: "Kharif",
        duration: "90–110 days",
        water: "Moderate",
        soil: "Well-drained loam",
        temperature: "20–30°C",
        tip: "Use quality seed and ensure good drainage.",
      },
      {
        name: "Mustard",
        hindi: "सरसों",
        season: "Rabi",
        duration: "110–140 days",
        water: "Low–moderate",
        soil: "Sandy loam",
        temperature: "10–25°C",
        tip: "Scout for aphids and follow local recommendations.",
      },
      {
        name: "Maize",
        hindi: "मक्का",
        season: "Kharif / Rabi",
        duration: "90–120 days",
        water: "Moderate",
        soil: "Fertile loam",
        temperature: "18–32°C",
        tip: "Keep fields weed-free during early growth.",
      },
      {
        name: "Chickpea",
        hindi: "चना",
        season: "Rabi",
        duration: "100–120 days",
        water: "Low",
        soil: "Sandy loam",
        temperature: "15–25°C",
        tip: "Avoid excess irrigation and scout for pod borer.",
      },
    ]);
  if (!(await Product.countDocuments()))
    await Product.insertMany([
      {
        name: "Neem-based Bio Pesticide",
        category: "Crop protection",
        description: "Botanical pest management support",
        price: 320,
        unit: "1 litre",
        seller: "GreenGrow Agro",
        stock: 50,
      },
      {
        name: "Organic Vermicompost",
        category: "Soil health",
        description: "Organic matter for improved soil structure",
        price: 240,
        unit: "25 kg bag",
        seller: "SoilCare Farms",
        stock: 100,
      },
      {
        name: "Drip Irrigation Starter Kit",
        category: "Irrigation",
        description: "Water-efficient irrigation starter kit",
        price: 1850,
        unit: "1 set",
        seller: "JalTech Solutions",
        stock: 20,
      },
      {
        name: "Vegetable Seed Pack",
        category: "Seeds",
        description: "Seasonal kitchen garden seed collection",
        price: 180,
        unit: "5 varieties",
        seller: "Beej Bhandar",
        stock: 80,
      },
    ]);
  if (!(await Scheme.countDocuments()))
    await Scheme.insertMany([
      {
        name: "PM-KISAN",
        category: "Income support",
        description: "Income support for eligible landholding farmer families.",
        url: "https://pmkisan.gov.in/",
      },
      {
        name: "Pradhan Mantri Fasal Bima Yojana",
        category: "Crop insurance",
        description: "Crop insurance support against specified natural risks.",
        url: "https://pmfby.gov.in/",
      },
      {
        name: "Soil Health Card",
        category: "Soil health",
        description: "Soil testing and nutrient recommendations.",
        url: "https://soilhealth.dac.gov.in/",
      },
      {
        name: "e-NAM",
        category: "Market access",
        description:
          "Online national agriculture market connecting APMC mandis.",
        url: "https://enam.gov.in/",
      },
    ]);
  const { ADMIN_EMAIL, ADMIN_PASSWORD, ADMIN_NAME } = process.env;
  if (
    ADMIN_EMAIL &&
    ADMIN_PASSWORD &&
    !(await User.exists({ email: ADMIN_EMAIL.toLowerCase() }))
  ) {
    await User.create({
      name: ADMIN_NAME || "Admin",
      email: ADMIN_EMAIL,
      password: await bcrypt.hash(ADMIN_PASSWORD, 12),
      role: "admin",
    });
    console.log("Admin account created:", ADMIN_EMAIL);
  }
}
async function start() {
  if (!process.env.MONGODB_URI || !process.env.JWT_SECRET) {
    console.error("Configure MONGODB_URI and JWT_SECRET in .env");
    process.exit(1);
  }
  await mongoose.connect(process.env.MONGODB_URI);
  console.log("MongoDB connected");
  await seed();
  const port = process.env.PORT || 5000;
  app.listen(port, () =>
    console.log(`API running on http://localhost:${port}`),
  );
}
start().catch((e) => {
  console.error("Startup failed:", e.message);
  process.exit(1);
});
