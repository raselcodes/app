import "dotenv/config";
import { ObjectId } from "mongodb";
import { connectDb, collections } from "./db.js";
import { auth } from "./auth.js";

// Development seed: categories + demo listings (approved/featured) + test accounts.
// Accounts are created through BetterAuth's own signUp API (correct password hashing).
// Run: node seed.js   (server .env must point at your dev MongoDB)
const { users, categories, listings } = collections;
const TEST = [
  { name: "Admin User", email: "admin@bechedaw.test", password: "Admin123", role: "admin" },
  { name: "Buyer User", email: "buyer@bechedaw.test", password: "Buyer123", role: "user" },
  { name: "Seller User", email: "seller@bechedaw.test", password: "Seller123", role: "seller", sellerStatus: "approved", businessName: "Seller User Store", businessDescription: "Demo approved seller on Bechedaw." },
];
const CATS = [
  ["Electronics", "Phones, laptops & gadgets", "https://images.unsplash.com/photo-1498049794561-7780e7231661?w=800&q=60"],
  ["Vehicles", "Cars, bikes & parts", "https://images.unsplash.com/photo-1503376780353-7e6692767b70?w=800&q=60"],
  ["Furniture", "Home & office furniture", "https://images.unsplash.com/photo-1555041469-a586c61ea9bc?w=800&q=60"],
  ["Books", "Textbooks & novels", "https://images.unsplash.com/photo-1544716278-ca5e3f4abd8c?w=800&q=60"],
  ["Fashion", "Clothing, shoes & accessories", "https://images.unsplash.com/photo-1441986300917-64674bd600d8?w=800&q=60"],
  ["Home Appliances", "Fridges, washers & more", "https://images.unsplash.com/photo-1571175443880-49e1d25b2bc5?w=800&q=60"],
];
const img = (id) => `https://images.unsplash.com/${id}?w=900&q=70`;
async function ensureUser(u) {
  let doc = await users.findOne({ email: u.email });
  if (!doc) {
    try {
      const r = await auth.api.signUpEmail({ body: { name: u.name, email: u.email, password: u.password } });
      const id = r?.user?.id;
      doc = id ? await users.findOne({ _id: { $in: [id, (()=>{try{return new ObjectId(id)}catch{return id}})()] } }) : await users.findOne({ email: u.email });
    } catch (e) { console.warn("signUp failed for", u.email, e?.message); doc = await users.findOne({ email: u.email }); }
  }
  if (doc) {
    const set = { role: u.role };
    if (u.sellerStatus) set.sellerStatus = u.sellerStatus;
    if (u.businessName) set.businessName = u.businessName;
    if (u.businessDescription) set.businessDescription = u.businessDescription;
    await users.updateOne({ _id: doc._id }, { $set: set });
    return doc;
  }
  return null;
}
await connectDb();
const made = {};
for (const u of TEST) { const d = await ensureUser(u); if (d) made[u.role] = d; console.log("user:", u.email, d ? String(d._id) : "FAILED"); }
const catIds = {};
for (const [name, description, image] of CATS) {
  let c = await categories.findOne({ name });
  if (!c) { const r = await categories.insertOne({ name, description, image, isActive: true, createdAt: new Date() }); c = { _id: r.insertedId, name }; }
  catIds[name] = String(c._id);
}
const seller = made.seller;
if (seller) {
  const demo = [
    ["iPhone 12 — 128GB, Battery 89%", "Well kept iPhone 12, Face ID and cameras perfect. Box and cable included.", 38000, "Electronics", "like-new", "Dhaka", img("photo-1510557880182-3d4d3cba35a5"), true],
    ["Toyota Corolla Axio 2015", "Family car, regularly serviced, papers up to date. Test drive welcome in Dhaka.", 1650000, "Vehicles", "used", "Dhaka", img("photo-1552519507-da3b142c6e3d"), true],
    ["MacBook Pro 2020 (i5, 16GB)", "Great for office/study. Battery cycle 210, no dent or scratch.", 92000, "Electronics", "used", "Chattogram", img("photo-1517336714731-489689fd1ca8"), false],
    ["Solid Wood Dining Table (6-seat)", "Imported gamari wood, very sturdy. Selling due to moving abroad.", 18000, "Furniture", "like-new", "Sylhet", img("photo-1615066390971-03e4e1c36ddf"), false],
    ["HSC Physics & Math Books Set", "Full set, highlighted lightly, board questions solved.", 1200, "Books", "used", "Khulna", img("photo-1544716278-ca5e3f4abd8c"), false],
    ["Men's Winter Jacket (L)", "Used one season, no damage, warm and stylish.", 1500, "Fashion", "like-new", "Rajshahi", img("photo-1551028719-00167b16eac5"), false],
    ["Samsung Double-Door Fridge 280L", "Cooling perfect, compressor warranty remaining.", 35000, "Home Appliances", "refurbished", "Dhaka", img("photo-1571175443880-49e1d25b2bc5"), true],
    ["Yamaha FZS Bike 2019", "Single hand, 18k km run, new tyres. All papers ready.", 185000, "Vehicles", "used", "Cumilla", img("photo-1558981403-c5f9899a28bc"), false],
  ];
  for (const [title, description, price, cat, condition, location, image, isFeatured] of demo) {
    if (await listings.findOne({ title })) continue;
    await listings.insertOne({ title, description, price, categoryId: catIds[cat], category: cat, condition, location, images: [image], image, sellerId: String(seller._id), sellerName: seller.name, sellerEmail: seller.email, status: "approved", isFeatured, views: Math.floor(Math.random()*800)+40, createdAt: new Date(Date.now() - Math.random()*86400000*20), updatedAt: new Date() });
    console.log("listing:", title);
  }
}
console.log("Seed done. Test logins -> admin@bechedaw.test / Admin123 · buyer@bechedaw.test / Buyer123 · seller@bechedaw.test / Seller123");
process.exit(0);
