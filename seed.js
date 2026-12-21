// Run once: node seed.js  (adds sample approved Pizza & Pitha products if the catalogue is empty)
import "dotenv/config";
import dns from "node:dns";
import { MongoClient } from "mongodb";

dns.setServers(["8.8.8.8", "8.8.4.4"]);
const client = new MongoClient(process.env.MONGODB_URI);
const now = new Date();
const img = (id) => `https://images.unsplash.com/${id}?w=800&h=500&fit=crop`;

const rows = [
  ["Cheese Burst Pizza", "Pizza", 450, "photo-1513104890138-7c749659a591", "Vendor", "Hand-tossed crust loaded with mozzarella, tomato sauce and oregano. Baked fresh on order."],
  ["Chicken Tikka Pizza", "Pizza", 650, "photo-1565299624946-b28f40a0ae38", "Pizza Point", "Smoky chicken tikka chunks, capsicum, onion and extra cheese on a crisp base."],
  ["Veggie Supreme Pizza", "Pizza", 520, "photo-1574071318508-1cdbab80d002", "Vendor", "Garden vegetables, sweet corn, olives and three-cheese blend."],
  ["Chitoi Pitha (4 pcs)", "Pitha", 120, "photo-1504674900247-0877df9cc836", "Pitha House", "Soft chitoi pitha served with spicy beef bhuna or dhonia pata chutney."],
  ["Vapa Pitha", "Pitha", 80, "photo-1540189549336-e6e99c629bfe", "Pitha House", "Steamed rice cake with date molasses (khejur gur) and coconut filling."],
  ["Patisapta (2 pcs)", "Pitha", 150, "photo-1551024506-0bccd828d307", "Sweet Corner", "Thin crepe rolled around sweet kheer filling — a winter favourite."],
].map(([name, category, price, photo, vendorName, description], i) => ({
  name,
  category,
  price,
  image: img(photo),
  description,
  vendorId: "seed-vendor",
  vendorName,
  vendorEmail: "seed@pizza-pitha.example",
  status: "approved",
  createdAt: new Date(now.getTime() - (rowsCount(i) * 864e5)),
  updatedAt: now,
}));
function rowsCount(i) { return 6 - i; }

await client.connect();
const dbName = new URL(process.env.MONGODB_URI).pathname.replace(/^\/+/, "").split("?")[0] || "pizza-pitha";
const products = client.db(dbName).collection("products");
const existing = await products.countDocuments({ status: "approved" });
if (existing > 0) {
  console.log(`Catalogue already has ${existing} approved products — skipping seed.`);
} else {
  const r = await products.insertMany(rows);
  console.log("Seeded", r.insertedCount, "approved Pizza/Pitha products");
}
await client.close();
