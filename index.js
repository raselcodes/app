import "dotenv/config";
import express from "express";
import cors from "cors";
import { ObjectId } from "mongodb";
import { createRemoteJWKSet, jwtVerify } from "jose";
import Stripe from "stripe";
import multer from "multer";
import { toNodeHandler } from "better-auth/node";
import { db, collections, ensureIndexes, connectDb, configError } from "./db.js";
import { auth } from "./auth.js";

const app = express();
const PORT = process.env.PORT || 8000;
app.set("trust proxy", 1);
process.on("unhandledRejection", (e) => console.error("Unhandled rejection:", e?.message || e));
const CLIENT = (process.env.CLIENT_URL || "http://localhost:3000").replace(/\/+$/, "");
const AUTH_BASE = (process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`).replace(/\/+$/, "");
const allowedOrigins = new Set(["http://localhost:3000","http://localhost:3001","http://127.0.0.1:3000","http://127.0.0.1:3001","https://web.vercel.app","https://web-blue-tau-40.vercel.app","https://client2-ten-eta.vercel.app",CLIENT,...String(process.env.CLIENT_ORIGINS||"").split(",").map(o=>o.trim().replace(/\/+$/,"")).filter(Boolean)]);
const previewRe = /^https:\/\/(web|client2|client)(-[a-z0-9]+)*\.vercel\.app$/i;
app.use(cors({ origin: (o, cb) => (!o || allowedOrigins.has(o) || previewRe.test(o)) ? cb(null,true) : cb(new Error("Origin not allowed")), credentials: true }));
app.use(express.json({ limit: "2mb" }));

const { users, categories, listings, orders, payments, reviews, sellerApplications, notifications, subscribers } = collections;
const oid = (id) => (typeof id === "string" && ObjectId.isValid(id) ? new ObjectId(id) : id instanceof ObjectId ? id : null);
const oidOrStr = (id) => String(id || "");
const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const fail = (res, s, m) => res.status(s).json({ success: false, message: m });
const pageParams = (req, def = 12) => { const page = Math.max(1, parseInt(req.query.page||"1",10)||1); const limit = Math.min(100, Math.max(1, parseInt(req.query.limit||String(def),10)||def)); return { page, limit, skip:(page-1)*limit }; };
const paged = (items,total,page,limit) => ({ items, total, page, limit, pages: Math.max(1, Math.ceil(total/limit)), totalPages: Math.max(1, Math.ceil(total/limit)) });
export const normalizeRole = (r) => r === "admin" ? "admin" : (r === "seller" || r === "vendor" || r === "teacher") ? "seller" : "user";
const userFilter = (id) => { const s = String(id); const o = ObjectId.isValid(s) ? new ObjectId(s) : null; return o ? { _id: { $in: [o, s] } } : { _id: s }; };
const safeUser = (u) => u ? ({
  id: String(u._id), name: u.name||"", email: u.email||"", image: u.image||"", role: normalizeRole(u.role),
  sellerStatus: u.sellerStatus || null, businessName: u.businessName||"", businessDescription: u.businessDescription||"",
  phone: u.phone||"", address: u.address||"", isBanned: Boolean(u.isBanned), wishlist: Array.isArray(u.wishlist)? u.wishlist.map(String):[],
  emailVerified: Boolean(u.emailVerified), createdAt: u.createdAt||null,
}) : null;
async function notify(userId, title, message, type="info") { if (!userId) return; try { await notifications.insertOne({ userId: String(userId), title, message, type, isRead:false, createdAt:new Date() }); } catch {} }

// health before DB guard
app.get("/api/health", (_req,res)=>{ if (configError||!auth) return res.status(503).json({status:"error", db: db?db.databaseName:null, message: configError||"BETTER_AUTH_SECRET missing"}); res.json({status:"ok", db: db.databaseName, app:"Bechedaw.com API"}); });
app.get("/", (_req,res)=>res.json({status:"Bechedaw.com API running", health:"/api/health"}));

let indexesReady=false;
app.use(async (_req,res,next)=>{ if(configError) return fail(res,503,configError); if(!auth) return fail(res,503,"Server auth not configured (BETTER_AUTH_SECRET)."); try{ await connectDb(); if(!indexesReady){ await ensureIndexes(); indexesReady=true; } next(); }catch(e){ console.error("DB failed",e?.message); fail(res,503,`Database unavailable (${e?.message})`);} });

if (auth) { app.all("/api/auth/*", toNodeHandler(auth)); app.all("/api/auth", toNodeHandler(auth)); }

const JWKS = createRemoteJWKSet(new URL(`${AUTH_BASE}/api/auth/jwks`));
async function verifyToken(req){ const t=(req.headers.authorization||"").replace(/^Bearer\s+/i,"").trim(); if(!t) return null; const {payload}=await jwtVerify(t,JWKS,{issuer:AUTH_BASE}); return payload; }
const requireAuth = async (req,res,next)=>{ try{ const p=await verifyToken(req); if(!p?.sub) return fail(res,401,"Login required"); const user=await users.findOne(userFilter(p.sub)); if(!user) return fail(res,401,"User not found. Please log in again."); if(user.isBanned) return fail(res,403,"This account has been banned. Contact support."); req.user=user; req.userInfo=safeUser(user); req.role=normalizeRole(user.role); next(); }catch{ fail(res,401,"Invalid or expired token"); } };
const optionalAuth = async (req,_res,next)=>{ try{ const p=await verifyToken(req); if(p?.sub){ const u=await users.findOne(userFilter(p.sub)); if(u){req.user=u;req.userInfo=safeUser(u);req.role=normalizeRole(u.role);} } }catch{} next(); };
const requireRole = (...roles)=>(req,res,next)=> roles.includes(req.role)? next() : fail(res,403,`Requires role: ${roles.join(" or ")}`);
const requireAdmin = requireRole("admin");
const requireSellerApproved = (req,res,next)=>{ if(req.role!=="seller") return fail(res,403,"Seller account required"); if(req.user.sellerStatus!=="approved") return fail(res,403,"Your seller application is pending admin approval. You cannot create listings yet."); next(); };
// simple in-memory rate limit for sensitive endpoints
const hits=new Map();
const rateLimit=(max=30,ms=60000)=>(req,res,next)=>{ const k=(req.ip||"")+"|"+req.path; const now=Date.now(); const arr=(hits.get(k)||[]).filter(t=>now-t<ms); if(arr.length>=max) return fail(res,429,"Too many requests. Please try again shortly."); arr.push(now); hits.set(k,arr); next(); };

// ---------- images (ImgBB, key server-side) ----------
const imageUpload = multer({ storage: multer.memoryStorage(), limits:{fileSize:5*1024*1024}, fileFilter:(_,f,cb)=>["image/jpeg","image/png","image/webp","image/gif"].includes(f.mimetype)?cb(null,true):cb(new Error("Upload JPG/PNG/GIF/WEBP")) }).single("image");
const handleUpload=(req,res)=>imageUpload(req,res,async(err)=>{ if(err?.code==="LIMIT_FILE_SIZE") return fail(res,413,"Image must be 5MB or smaller"); if(err) return fail(res,400,err.message); if(!process.env.IMGBB_API_KEY) return fail(res,503,"Image upload not configured (IMGBB_API_KEY)"); if(!req.file) return fail(res,400,"Choose an image"); try{ const body=new URLSearchParams({image:req.file.buffer.toString("base64")}); const r=await fetch(`https://api.imgbb.com/1/upload?key=${encodeURIComponent(process.env.IMGBB_API_KEY)}`,{method:"POST",body}); const j=await r.json().catch(()=>({})); if(!r.ok||!j.success) return fail(res,502,"Image host rejected upload"); res.status(201).json({success:true,url:j.data.display_url||j.data.url}); }catch{ fail(res,502,"Unable to upload image"); } });
app.post("/api/images/upload", optionalAuth, handleUpload);

// ---------- users ----------
app.get("/api/users/me", requireAuth, (req,res)=>res.json({user:req.userInfo}));
app.put("/api/users/me/profile", requireAuth, async(req,res)=>{
  const b=req.body||{}; const set={updatedAt:new Date()};
  if(b.name!==undefined) set.name=String(b.name).trim().slice(0,80);
  if(b.image!==undefined) set.image=String(b.image).trim();
  if(b.phone!==undefined) set.phone=String(b.phone).trim().slice(0,30);
  if(b.address!==undefined) set.address=String(b.address).trim().slice(0,300);
  if(b.businessName!==undefined) set.businessName=String(b.businessName).trim().slice(0,120);
  if(b.businessDescription!==undefined) set.businessDescription=String(b.businessDescription).trim().slice(0,1000);
  if(set.name!==undefined && set.name.length<2) return fail(res,400,"Name is too short");
  await users.updateOne(userFilter(req.user._id),{$set:set});
  const fresh=await users.findOne(userFilter(req.user._id)); res.json({success:true,user:safeUser(fresh)});
});
app.post("/api/users/me/set-role", requireAuth, async(req,res)=>{
  if(req.role==="admin") return fail(res,403,"Admin role cannot be changed here");
  const wanted=req.body?.role; const intent=req.body?.intent;
  const wantSeller = wanted==="seller"||wanted==="vendor"||intent==="sell";
  const wantUser = wanted==="user"||intent==="buy";
  if(!wantSeller && !wantUser) return fail(res,400,"role must be 'user' or 'seller'");
  if(req.user.sellerStatus==="approved" && wantUser){ /* approved seller stays seller */ return res.json({success:true,user:req.userInfo,message:"Approved seller account kept"}); }
  const set = wantSeller ? {role:"seller", sellerStatus: req.user.sellerStatus==="approved" ? "approved" : "pending"} : {role:"user"};
  // If buyer who was rejected seller goes back to user, clear pending flag? keep rejected record in applications.
  if(wantUser) set.sellerStatus = null;
  if(set.businessName!==undefined){}
  if(req.body?.businessName) set.businessName=String(req.body.businessName).slice(0,120);
  if(req.body?.businessDescription) set.businessDescription=String(req.body.businessDescription).slice(0,1000);
  await users.updateOne(userFilter(req.user._id),{$set:set});
  if(wantSeller && req.body?.businessName){
    await sellerApplications.insertOne({userId:String(req.user._id), userEmail:req.user.email, userName:req.user.name||"", businessName:String(req.body.businessName), businessDescription:String(req.body.businessDescription||""), nidOrDocument:String(req.body.nidOrDocument||req.body.document||""), status:"pending", createdAt:new Date()});
  }
  const fresh=await users.findOne(userFilter(req.user._id)); res.json({success:true,user:safeUser(fresh)});
});

// ---------- wishlist ----------
const wishIds=(u)=>Array.isArray(u.wishlist)?u.wishlist.map(String):[];
app.get("/api/wishlist", requireAuth, async(req,res)=>{ const ids=wishIds(req.user).map(id=>oid(id)).filter(Boolean); const items=ids.length? await listings.find({_id:{$in:ids},status:{$in:["approved","active"]}}).toArray() : []; res.json({items, wishlist:wishIds(req.user)}); });
app.post("/api/wishlist/toggle", requireAuth, async(req,res)=>{
  const id=String(req.body?.listingId||req.body?.id||""); const o=oid(id); if(!o) return fail(res,400,"Invalid listing ID");
  const l=await listings.findOne({_id:o}); if(!l) return fail(res,404,"Listing not found");
  let cur=wishIds(req.user); const has=cur.includes(id);
  cur = has ? cur.filter(x=>x!==id) : [...cur,id];
  await users.updateOne(userFilter(req.user._id),{$set:{wishlist:cur}});
  res.json({success:true, wishlisted:!has, wishlist:cur});
});
app.delete("/api/wishlist/:listingId", requireAuth, async(req,res)=>{ const cur=wishIds(req.user).filter(x=>x!==String(req.params.listingId)); await users.updateOne(userFilter(req.user._id),{$set:{wishlist:cur}}); res.json({success:true,wishlist:cur}); });

// ---------- categories ----------
const catShape=(c)=>({...c,id:String(c._id),_id:String(c._id)});
app.get("/api/categories", async(_req,res)=>{ const list=await categories.find({isActive:{$ne:false}}).sort({name:1}).toArray(); res.json(list.map(catShape)); });
app.get("/api/categories/:id", async(req,res)=>{ const o=oid(req.params.id); const c=o?await categories.findOne({_id:o}):await categories.findOne({name:req.params.id}); if(!c) return fail(res,404,"Category not found"); res.json(catShape(c)); });
app.post("/api/categories", requireAuth, requireAdmin, async(req,res)=>{
  const name=String(req.body?.name||"").trim(); if(name.length<2) return fail(res,400,"Category name required");
  if(await categories.findOne({name:{$regex:`^${esc(name)}$`,$options:"i"}})) return fail(res,409,"Category already exists");
  const doc={name, description:String(req.body?.description||""), image:String(req.body?.image||""), isActive:req.body?.isActive!==false, createdAt:new Date()};
  const r=await categories.insertOne(doc); res.status(201).json({success:true,category:catShape({...doc,_id:r.insertedId})});
});
app.put("/api/categories/:id", requireAuth, requireAdmin, async(req,res)=>{ const o=oid(req.params.id); if(!o) return fail(res,400,"Invalid ID"); const set={}; ["name","description","image"].forEach(k=>{ if(req.body?.[k]!==undefined) set[k]=String(req.body[k]); }); if(req.body?.isActive!==undefined) set.isActive=Boolean(req.body.isActive); const r=await categories.updateOne({_id:o},{$set:set}); if(!r.matchedCount) return fail(res,404,"Category not found"); res.json({success:true}); });
app.delete("/api/categories/:id", requireAuth, requireAdmin, async(req,res)=>{ const o=oid(req.params.id); if(!o) return fail(res,400,"Invalid ID"); const used=await listings.countDocuments({categoryId:String(o)}); if(used>0) return fail(res,409,`Category is used by ${used} listing(s). Reassign or deactivate it instead.`); const r=await categories.deleteOne({_id:o}); if(!r.deletedCount) return fail(res,404,"Category not found"); res.json({success:true}); });

// ---------- listings ----------
const CONDITIONS=["new","like-new","used","refurbished"];
async function enrich(list){
  if(!list.length) return list;
  const catIds=[...new Set(list.map(l=>String(l.categoryId||"")).filter(Boolean))];
  const sellerIds=[...new Set(list.map(l=>String(l.sellerId||"")).filter(Boolean))];
  const catOidIds=catIds.map(id=>oid(id)).filter(Boolean);
  const [cats,sellers]=await Promise.all([
    catOidIds.length? categories.find({_id:{$in:catOidIds}}).toArray().catch(()=>[]) : [],
    sellerIds.length? users.find({_id:{$in:sellerIds.flatMap(id=>{const o=oid(id);return o?[o,id]:[id];})}}).toArray().catch(()=>[]) : [],
  ]);
  const catMap=new Map(cats.map(c=>[String(c._id),c.name])); const sellerMap=new Map(sellers.map(s=>[String(s._id),s]));
  return list.map(l=>{ const s=sellerMap.get(String(l.sellerId)); return {...l,_id:String(l._id), categoryName: l.categoryName||catMap.get(String(l.categoryId))||l.category||"", sellerName: l.sellerName||s?.name||"", sellerEmail: s?.email||l.sellerEmail||"", sellerImage: s?.image||""}; });
}
function cleanListing(b, existing={}){
  const src={...existing,...b};
  const images=Array.isArray(src.images)? src.images : (src.image? [src.image]:[]);
  return {
    title:String(src.title||src.name||"").trim(),
    description:String(src.description||"").trim(),
    images: images.map(x=>String(x).trim()).filter(Boolean).slice(0,6),
    image: images[0]||String(src.image||"").trim(),
    price:Number(src.price),
    categoryId:String(src.categoryId||""),
    category:String(src.category||""),
    condition:CONDITIONS.includes(src.condition)?src.condition:"used",
    location:String(src.location||"").trim(),
  };
}
function validListing(p){ return p.title.length>=3 && p.description.length>=10 && Number.isFinite(p.price) && p.price>0 && p.categoryId && p.condition && p.location.length>=2 && p.images.length>=1 && p.images.every(u=>/^https?:\/\//i.test(u)); }
async function listingFilter(req){
  const {search,q,category,categoryId,minPrice,maxPrice,condition,location,featured}=req.query;
  const f={status:{$in:["approved","active"]}};
  const term=String(search||q||"").trim(); if(term) f.$or=[{title:{$regex:esc(term),$options:"i"}},{description:{$regex:esc(term),$options:"i"}}];
  if(categoryId) f.categoryId=String(categoryId);
  else if(category){ const c=await categories.findOne({name:{$regex:`^${esc(category)}$`,$options:"i"}}); if(c) f.categoryId=String(c._id); else f.category=String(category); }
  if(condition && CONDITIONS.includes(condition)) f.condition=condition;
  if(location) f.location={$regex:esc(location),$options:"i"};
  if(featured==="true") f.isFeatured=true;
  const pf={}; if(minPrice!==""&&Number.isFinite(Number(minPrice))) pf.$gte=Number(minPrice); if(maxPrice!==""&&Number.isFinite(Number(maxPrice))) pf.$lte=Number(maxPrice); if(Object.keys(pf).length) f.price=pf;
  return f;
}
const sortMap={newest:{createdAt:-1},"price-asc":{price:1},"price-desc":{price:-1},price:{price:1},popular:{views:-1},views:{views:-1}};

app.get("/api/listings/featured", async(req,res)=>{ const limit=Math.min(24,parseInt(req.query.limit||"8",10)||8); const items=await listings.find({status:{$in:["approved","active"]},isFeatured:true}).sort({views:-1,createdAt:-1}).limit(limit).toArray(); res.json({items:await enrich(items)}); });
app.get("/api/listings/public", async(req,res)=>{ const f=await listingFilter(req); const {page,limit,skip}=pageParams(req); const [items,total]=await Promise.all([listings.find(f).sort(sortMap[req.query.sort]||{createdAt:-1}).skip(skip).limit(limit).toArray(), listings.countDocuments(f)]); res.json(paged(await enrich(items),total,page,limit)); });
// aliases used by older links
app.get("/api/listings", async(req,res)=>{ if(req.query.mine) return fail(res,401,"Login required"); const f=await listingFilter(req); const {page,limit,skip}=pageParams(req); const [items,total]=await Promise.all([listings.find(f).sort(sortMap[req.query.sort]||{createdAt:-1}).skip(skip).limit(limit).toArray(), listings.countDocuments(f)]); res.json(paged(await enrich(items),total,page,limit)); });

app.get("/api/listings/mine", requireAuth, requireRole("seller","admin"), async(req,res)=>{ const f=req.role==="admin"&&req.query.all==="true"?{}:{sellerId:String(req.user._id)}; const list=await listings.find(f).sort({createdAt:-1}).toArray(); res.json(await enrich(list)); });
app.get("/api/listings/admin/pending", requireAuth, requireAdmin, async(_req,res)=>{ const list=await listings.find({status:"pending"}).sort({createdAt:-1}).toArray(); res.json(await enrich(list)); });
app.get("/api/listings/admin/all", requireAuth, requireAdmin, async(req,res)=>{ const f={}; if(req.query.status) f.status=String(req.query.status); if(req.query.search) f.title={$regex:esc(req.query.search),$options:"i"}; if(req.query.categoryId) f.categoryId=String(req.query.categoryId); const {page,limit,skip}=pageParams(req,20); const [items,total]=await Promise.all([listings.find(f).sort({createdAt:-1}).skip(skip).limit(limit).toArray(),listings.countDocuments(f)]); res.json(paged(await enrich(items),total,page,limit)); });

app.post("/api/listings", requireAuth, requireSellerApproved, async(req,res)=>{
  const p=cleanListing(req.body||{}); if(!validListing(p)) return fail(res,400,"Title (3+), description (10+), valid price, category, condition, location and at least one image URL are required");
  const cat=await categories.findOne({_id:oid(p.categoryId)}); if(!cat) return fail(res,400,"Category not found");
  const now=new Date(); const doc={...p, category:cat.name, sellerId:String(req.user._id), sellerName:req.user.name||"", sellerEmail:req.user.email||"", status:"pending", isFeatured:false, views:0, createdAt:now, updatedAt:now};
  const r=await listings.insertOne(doc); res.status(201).json({success:true,listing:{...doc,_id:String(r.insertedId)}});
});
app.get("/api/listings/:id", optionalAuth, async(req,res)=>{
  const o=oid(req.params.id); const l=o?await listings.findOne({_id:o}):null; if(!l) return fail(res,404,"Listing not found");
  const isOwner=req.user && String(req.user._id)===String(l.sellerId);
  const isPublic=["approved","active"].includes(l.status);
  if(!isPublic && !isOwner && req.role!=="admin") return fail(res,404,"Listing not found");
  if(isPublic && !isOwner) listings.updateOne({_id:o},{$inc:{views:1}}).catch(()=>{});
  const [enriched]=await enrich([l]); 
  const revs=await reviews.find({listingId:String(o)}).sort({createdAt:-1}).limit(20).toArray().catch(()=>[]);
  res.json({listing:{...enriched[0],views:(l.views||0)+(isPublic&&!isOwner?1:0)}, reviews:revs});
});
app.put("/api/listings/:id", requireAuth, requireSellerApproved, async(req,res)=>{
  const o=oid(req.params.id); if(!o) return fail(res,400,"Invalid ID");
  const ex=await listings.findOne({_id:o,sellerId:String(req.user._id)}); if(!ex) return fail(res,403,"You can only edit your own listings");
  if(ex.status==="sold") return fail(res,409,"Sold listings cannot be edited");
  const p=cleanListing(req.body||{}, ex); if(!validListing(p)) return fail(res,400,"Invalid listing data");
  const cat=await categories.findOne({_id:oid(p.categoryId)}); if(!cat) return fail(res,400,"Category not found");
  const changed = p.title!==ex.title||p.description!==ex.description||p.price!==ex.price||p.categoryId!==String(ex.categoryId)||p.condition!==ex.condition;
  const status = changed && ["approved","active"].includes(ex.status) ? "pending" : ex.status;
  await listings.updateOne({_id:o},{$set:{...p,category:cat.name,status,updatedAt:new Date()}});
  res.json({success:true,status,message: status==="pending"?"Saved — listing sent for re-approval":"Saved"});
});
app.delete("/api/listings/:id", requireAuth, async(req,res)=>{
  const o=oid(req.params.id); if(!o) return fail(res,400,"Invalid ID");
  const ex=await listings.findOne({_id:o}); if(!ex) return fail(res,404,"Listing not found");
  if(req.role!=="admin" && String(ex.sellerId)!==String(req.user._id)) return fail(res,403,"You can only delete your own listings");
  // Orders keep snapshot fields (title/price/image), so history is preserved.
  await listings.deleteOne({_id:o}); res.json({success:true});
});
const adminListing=(action)=>(async(req,res)=>{ const o=oid(req.params.id); if(!o) return fail(res,400,"Invalid ID"); const l=await listings.findOne({_id:o}); if(!l) return fail(res,404,"Listing not found");
  if(action==="feature"){ await listings.updateOne({_id:o},{$set:{isFeatured:!l.isFeatured,updatedAt:new Date()}}); return res.json({success:true,isFeatured:!l.isFeatured}); }
  const status=action==="approve"?"approved":"rejected";
  await listings.updateOne({_id:o},{$set:{status,reviewedAt:new Date(),updatedAt:new Date()}});
  await notify(l.sellerId, `Listing ${status}`, `"${l.title}" was ${status} by admin.`, "listing");
  res.json({success:true,status});
});
app.post("/api/listings/admin/:id/approve", requireAuth, requireAdmin, adminListing("approve"));
app.post("/api/listings/admin/:id/reject", requireAuth, requireAdmin, adminListing("reject"));
app.post("/api/listings/admin/:id/feature", requireAuth, requireAdmin, adminListing("feature"));
app.delete("/api/listings/admin/:id", requireAuth, requireAdmin, async(req,res)=>{ const o=oid(req.params.id); const r=o&&await listings.deleteOne({_id:o}); if(!r?.deletedCount) return fail(res,404,"Listing not found"); res.json({success:true}); });

// ---------- seller applications ----------
app.post("/api/seller-applications", requireAuth, async(req,res)=>{
  const businessName=String(req.body?.businessName||req.user.businessName||"").trim();
  const businessDescription=String(req.body?.businessDescription||req.user.businessDescription||"").trim();
  const nidOrDocument=String(req.body?.nidOrDocument||req.body?.document||"").trim();
  if(businessName.length<2) return fail(res,400,"Business name is required");
  const existing=await sellerApplications.findOne({userId:String(req.user._id),status:"pending"});
  if(existing) return fail(res,409,"You already have a pending seller application");
  const doc={userId:String(req.user._id),userEmail:req.user.email,userName:req.user.name||"",businessName,businessDescription,nidOrDocument,status:"pending",createdAt:new Date()};
  const r=await sellerApplications.insertOne(doc);
  await users.updateOne(userFilter(req.user._id),{$set:{role:"seller",sellerStatus:"pending",businessName,businessDescription}});
  res.status(201).json({success:true,application:{...doc,_id:String(r.insertedId)}});
});
app.get("/api/seller-applications/me", requireAuth, async(req,res)=>{ const list=await sellerApplications.find({userId:String(req.user._id)}).sort({createdAt:-1}).toArray(); res.json({applications:list.map(a=>({...a,_id:String(a._id)})), latest:list[0]||null}); });
app.get("/api/seller-applications", requireAuth, requireAdmin, async(req,res)=>{ const f={}; if(req.query.status) f.status=String(req.query.status); const list=await sellerApplications.find(f).sort({createdAt:-1}).toArray(); res.json(list.map(a=>({...a,_id:String(a._id)}))); });
const reviewApplication=(approve)=>(async(req,res)=>{ const o=oid(req.params.id); const a=o&&await sellerApplications.findOne({_id:o}); if(!a) return fail(res,404,"Application not found");
  const status=approve?"approved":"rejected";
  await sellerApplications.updateOne({_id:o},{$set:{status,reviewedBy:String(req.user._id),reviewedAt:new Date()}});
  await users.updateOne(userFilter(a.userId),{$set: approve?{role:"seller",sellerStatus:"approved",businessName:a.businessName,businessDescription:a.businessDescription}:{role:"user",sellerStatus:"rejected"}});
  await notify(a.userId, approve?"Seller application approved":"Seller application rejected", approve?"Congratulations! You can now create listings.":"Your seller application was rejected. You remain a buyer; you can re-apply.", "seller");
  res.json({success:true,status});
});
app.post("/api/seller-applications/:id/approve", requireAuth, requireAdmin, reviewApplication(true));
app.post("/api/seller-applications/:id/reject", requireAuth, requireAdmin, reviewApplication(false));

// ---------- Stripe: dynamic pricing, NO webhooks, backend verification ----------
let stripeClient=null; const getStripe=()=>{ if(!process.env.STRIPE_SECRET_KEY) return null; if(!stripeClient) stripeClient=new Stripe(process.env.STRIPE_SECRET_KEY); return stripeClient; };
const STRIPE_CURRENCY=(process.env.STRIPE_CURRENCY||"usd").toLowerCase();
async function createListingCheckout(req,res){
  const stripe=getStripe(); if(!stripe) return fail(res,503,"Stripe is not configured. Set STRIPE_SECRET_KEY on the server.");
  const listingId=String(req.body?.listingId||req.body?.productId||""); const o=oid(listingId); if(!o) return fail(res,400,"listingId is required");
  const listing=await listings.findOne({_id:o}); if(!listing||!["approved","active"].includes(listing.status)) return fail(res,404,"Listing is not available for purchase");
  const buyerId=String(req.user._id);
  if(String(listing.sellerId)===buyerId) return fail(res,400,"You cannot buy your own listing");
  const shippingAddress=String(req.body?.shippingAddress||req.body?.address||req.user.address||"").trim();
  if(!shippingAddress) return fail(res,400,"Shipping address is required");
  // Reuse an existing unpaid pending order for same listing+buyer to avoid duplicates on retry.
  let order=await orders.findOne({buyerId,listingId:String(listing._id),status:"pending",paymentStatus:"unpaid"});
  const now=new Date();
  const amount=Number(listing.price); // price ALWAYS from MongoDB
  if(!order){
    const doc={buyerId,sellerId:String(listing.sellerId),listingId:String(listing._id), buyerName:req.user.name||"",buyerEmail:req.user.email,sellerName:listing.sellerName||"", listingTitle:listing.title, listingImage:listing.image||listing.images?.[0]||"", amount, currency:STRIPE_CURRENCY, status:"pending", paymentStatus:"unpaid", shippingAddress, createdAt:now, updatedAt:now};
    const r=await orders.insertOne(doc); order={...doc,_id:r.insertedId};
  }
  try{
    const session=await stripe.checkout.sessions.create({
      mode:"payment",
      line_items:[{ quantity:1, price_data:{ currency:STRIPE_CURRENCY, unit_amount:Math.round(amount*100), product_data:{ name:String(listing.title).slice(0,200), description:String(listing.description||"").slice(0,500), images: listing.image? [listing.image]:[] } } }],
      customer_email:req.user.email,
      client_reference_id:String(order._id),
      metadata:{ orderId:String(order._id), listingId:String(listing._id), buyerId, sellerId:String(listing.sellerId), buyerEmail:req.user.email, productTitle:String(listing.title).slice(0,100), amount:String(amount), currency:STRIPE_CURRENCY },
      payment_intent_data:{ metadata:{ orderId:String(order._id), buyerId } },
      success_url:`${CLIENT}/payment-success?session_id={CHECKOUT_SESSION_ID}&orderId=${order._id}`,
      cancel_url:`${CLIENT}/payment-cancel?orderId=${order._id}`,
    });
    if(!session.url) return fail(res,502,"Stripe did not return checkout URL");
    await orders.updateOne({_id:oid(String(order._id))},{$set:{stripeSessionId:session.id,updatedAt:new Date()}});
    await payments.updateOne({orderId:String(order._id)},{ $setOnInsert:{createdAt:now}, $set:{orderId:String(order._id),buyerId,sellerId:String(listing.sellerId),amount:Math.round(amount*100),amountBdt:amount,currency:STRIPE_CURRENCY,method:"stripe",status:"pending",sessionId:session.id,transactionId:session.id,updatedAt:new Date()} },{upsert:true});
    res.status(201).json({success:true,url:session.url,sessionId:session.id,orderId:String(order._id),order:{...order,_id:String(order._id)}});
  }catch(e){ console.error("Stripe create failed",e?.message); fail(res,502,"Unable to create Stripe checkout session"); }
}
async function finalizePaidOrder(session, order){
  const now=new Date(); const amountTotal=session.amount_total;
  const paymentIntentId=typeof session.payment_intent==="string"?session.payment_intent:session.payment_intent?.id||null;
  // Idempotent: conditional update only unpaid->paid
  const upd=await orders.updateOne({_id:oid(String(order._id)),paymentStatus:{$ne:"paid"}},{$set:{paymentStatus:"paid",payment_status:"paid",status:"confirmed",transactionId:paymentIntentId||session.id,stripeSessionId:session.id,paidAt:now,updatedAt:now}});
  await payments.updateOne({sessionId:session.id},{$set:{status:"paid",paymentStatus:"paid",paymentIntentId,transactionId:paymentIntentId||session.id,amount:amountTotal,currency:session.currency,verifiedAt:now,updatedAt:now,gatewayResponse:{payment_status:session.payment_status,status:session.status,customer_email:session.customer_details?.email||session.customer_email||null}},$setOnInsert:{orderId:String(order._id),buyerId:String(order.buyerId),sellerId:String(order.sellerId),method:"stripe",sessionId:session.id,createdAt:now}},{upsert:true});
  if(upd.matchedCount){ await listings.updateOne({_id:oid(String(order.listingId))},{$set:{status:"sold",updatedAt:now}}); await notify(order.sellerId,"New paid order",`Order ${order._id} for "${order.listingTitle}" was paid. Please ship it.`,"order"); await notify(order.buyerId,"Payment successful",`Your payment for "${order.listingTitle}" was verified.`,"payment"); }
  return upd.matchedCount>0;
}
async function verifyPayment(req,res){
  const stripe=getStripe(); if(!stripe) return fail(res,503,"Stripe not configured");
  const sessionId=req.body?.sessionId||req.body?.session_id||req.query?.session_id;
  if(typeof sessionId!=="string"||!sessionId.startsWith("cs_")) return fail(res,400,"Valid sessionId required");
  const userId=String(req.user._id);
  try{
    const session=await stripe.checkout.sessions.retrieve(sessionId,{expand:["payment_intent"]});
    const orderId=session.metadata?.orderId||session.client_reference_id;
    const order=orderId?await orders.findOne({_id:oid(String(orderId))}):null;
    if(!order) return fail(res,404,"Order for this session not found");
    if(session.metadata?.buyerId && session.metadata.buyerId!==userId) return fail(res,403,"This session belongs to another user");
    if(String(order.buyerId)!==userId) return fail(res,403,"This order belongs to another user");
    if(session.mode!=="payment") return fail(res,409,"Checkout mode must be payment");
    // amount/currency must match DB order
    const expected=Math.round(Number(order.amount)*100);
    if(session.currency && order.currency && session.currency!==order.currency) return fail(res,409,"Currency mismatch");
    if(session.amount_total!==null && session.amount_total!==undefined && session.amount_total!==expected) return fail(res,409,"Amount mismatch with order");
    if(order.paymentStatus==="paid") return res.json({success:true,alreadyVerified:true,order:{...order,_id:String(order._id)}});
    if(session.payment_status!=="paid") return fail(res,409,"Payment is not completed yet");
    await finalizePaidOrder(session,order);
    const fresh=await orders.findOne({_id:oid(String(order._id))});
    res.json({success:true,alreadyVerified:false,order:{...fresh,_id:String(fresh._id)}});
  }catch(e){ if(e?.code===11000) return res.json({success:true,alreadyVerified:true}); console.error("Verify failed",e?.message); fail(res,502,"Unable to verify payment with Stripe. Please retry — your login/session is unaffected."); }
}
async function paymentStatus(req,res){
  const stripe=getStripe(); const orderId=req.query.orderId; const sessionId=req.query.sessionId||req.query.session_id;
  let order=null;
  if(orderId) order=await orders.findOne({_id:oid(String(orderId))});
  else if(sessionId && stripe){ try{ const s=await stripe.checkout.sessions.retrieve(sessionId); order=s.metadata?.orderId?await orders.findOne({_id:oid(String(s.metadata.orderId))}):null; }catch{} }
  if(!order) return fail(res,404,"Order not found");
  if(String(order.buyerId)!==String(req.user._id)&&String(order.sellerId)!==String(req.user._id)&&req.role!=="admin") return fail(res,403,"Not your order");
  // sync pending from Stripe (no webhook needed)
  if(order.paymentStatus!=="paid" && stripe && order.stripeSessionId){
    try{ const s=await stripe.checkout.sessions.retrieve(order.stripeSessionId,{expand:["payment_intent"]}); if(s.payment_status==="paid" && s.metadata?.buyerId===String(order.buyerId)){ await finalizePaidOrder(s,order); order=await orders.findOne({_id:order._id}); } }catch(e){ console.error("sync payment",e?.message); }
  }
  const payment=await payments.findOne({orderId:String(order._id)},{sort:{createdAt:-1}});
  res.json({success:true,order:{...order,_id:String(order._id)},payment, paymentStatus:order.paymentStatus, status:order.status});
}
app.post("/api/payments/create-checkout", requireAuth, rateLimit(20), createListingCheckout);
app.post("/api/stripe/create-checkout-session", requireAuth, rateLimit(20), createListingCheckout);
app.post("/api/payments/verify", requireAuth, rateLimit(30), verifyPayment);
app.post("/api/stripe/verify-payment", requireAuth, rateLimit(30), verifyPayment);
app.get("/api/payments/status", requireAuth, paymentStatus);
app.get("/api/stripe/payment-status", requireAuth, paymentStatus);
app.get("/api/payments/mine", requireAuth, async(req,res)=>{ const list=await payments.find({buyerId:String(req.user._id)}).sort({createdAt:-1}).toArray(); res.json(list.map(p=>({...p,_id:String(p._id)}))); });
app.get("/api/admin/transactions", requireAuth, requireAdmin, async(req,res)=>{ const {page,limit,skip}=pageParams(req,20); const [items,total]=await Promise.all([payments.find({}).sort({createdAt:-1}).skip(skip).limit(limit).toArray(),payments.countDocuments({})]); res.json(paged(items.map(p=>({...p,_id:String(p._id)})),total,page,limit)); });

// ---------- orders ----------
const orderShape=(o)=>o?{...o,_id:String(o._id)}:null;
app.get("/api/orders/mine", requireAuth, async(req,res)=>{ const list=await orders.find({buyerId:String(req.user._id)}).sort({createdAt:-1}).toArray(); res.json(list.map(orderShape)); });
app.get("/api/orders/incoming", requireAuth, requireRole("seller","admin"), async(req,res)=>{ const f={sellerId:String(req.user._id)}; if(req.query.status) f.status=String(req.query.status); const list=await orders.find(f).sort({createdAt:-1}).toArray(); res.json(list.map(orderShape)); });
app.get("/api/orders/admin/all", requireAuth, requireAdmin, async(req,res)=>{ const f={}; if(req.query.status) f.status=String(req.query.status); if(req.query.paymentStatus) f.paymentStatus=String(req.query.paymentStatus); if(req.query.search){ const rx={$regex:esc(req.query.search),$options:"i"}; f.$or=[{listingTitle:rx},{buyerEmail:rx},{buyerName:rx}]; try{ if(ObjectId.isValid(req.query.search)) f.$or.push({_id:new ObjectId(req.query.search)}); }catch{} } const {page,limit,skip}=pageParams(req,20); const [items,total]=await Promise.all([orders.find(f).sort({createdAt:-1}).skip(skip).limit(limit).toArray(),orders.countDocuments(f)]); res.json(paged(items.map(orderShape),total,page,limit)); });
app.get("/api/orders/:id", requireAuth, async(req,res)=>{ const o=oid(req.params.id); const order=o&&await orders.findOne({_id:o}); if(!order) return fail(res,404,"Order not found"); const uid=String(req.user._id); if(String(order.buyerId)!==uid&&String(order.sellerId)!==uid&&req.role!=="admin") return fail(res,403,"Not your order"); res.json({order:orderShape(order)}); });
// direct order creation without payment is intentionally NOT public: buying goes through Stripe checkout creation.
async function transition(req,res,allowed,to,who){
  const o=oid(req.params.id); const order=o&&await orders.findOne({_id:o}); if(!order) return fail(res,404,"Order not found");
  const uid=String(req.user._id);
  if(req.role!=="admin"){
    if(who==="buyer"&&String(order.buyerId)!==uid) return fail(res,403,"Only the buyer can do this");
    if(who==="seller"&&String(order.sellerId)!==uid) return fail(res,403,"Only the seller can do this");
  }
  if(!allowed.includes(order.status)) return fail(res,409,`Order cannot go from "${order.status}" to "${to}"`);
  await orders.updateOne({_id:o},{$set:{status:to,updatedAt:new Date()}});
  const other = who==="seller"? order.buyerId: order.sellerId;
  await notify(other,"Order update",`Order for "${order.listingTitle}" is now ${to}.`,"order");
  res.json({success:true,status:to,order:{...order,_id:String(o),status:to}});
}
app.post("/api/orders/:id/ship", requireAuth, requireRole("seller","admin"), (req,res)=>transition(req,res,["confirmed"],"shipped","seller"));
app.post("/api/orders/:id/deliver", requireAuth, (req,res)=>transition(req,res,["shipped"],"delivered","buyer"));
app.post("/api/orders/:id/mark-delivered", requireAuth, (req,res)=>transition(req,res,["shipped"],"delivered","buyer"));
app.post("/api/orders/:id/cancel", requireAuth, async(req,res)=>{
  const o=oid(req.params.id); const order=o&&await orders.findOne({_id:o}); if(!order) return fail(res,404,"Order not found");
  const uid=String(req.user._id); const isBuyer=String(order.buyerId)===uid, isSeller=String(order.sellerId)===uid;
  if(req.role==="admin") return transition(req,res,["pending","confirmed","shipped"],"cancelled",null).catch(()=>{});
  if(isBuyer) return transition(req,res,["pending"],"cancelled","buyer")(req,res);
  if(isSeller) return transition(req,res,["pending","confirmed"],"cancelled","seller")(req,res);
  return fail(res,403,"Not allowed to cancel this order");
});
app.post("/api/orders/:id/refund", requireAuth, requireAdmin, (req,res)=>transition(req,res,["confirmed","shipped","delivered"],"refunded",null));

// ---------- reviews ----------
app.post("/api/reviews", requireAuth, async(req,res)=>{
  const orderId=String(req.body?.orderId||""); const rating=Number(req.body?.rating); const comment=String(req.body?.comment||"").trim();
  if(!Number.isInteger(rating)||rating<1||rating>5) return fail(res,400,"Rating must be 1-5");
  if(comment.length<3) return fail(res,400,"Comment required");
  const order=await orders.findOne({_id:oid(orderId)}); if(!order) return fail(res,404,"Order not found");
  if(String(order.buyerId)!==String(req.user._id)) return fail(res,403,"Only the buyer of this order can review");
  if(order.status!=="delivered") return fail(res,409,"You can review only after delivery");
  if(await reviews.findOne({orderId})) return fail(res,409,"This order already has a review");
  const doc={orderId, reviewerId:String(req.user._id), reviewerName:req.user.name||"", sellerId:String(order.sellerId), listingId:String(order.listingId), rating, comment, createdAt:new Date()};
  try{ const r=await reviews.insertOne(doc); res.status(201).json({success:true,review:{...doc,_id:String(r.insertedId)}}); }catch(e){ if(e?.code===11000) return fail(res,409,"This order already has a review"); throw e; }
});
app.get("/api/reviews/mine", requireAuth, async(req,res)=>{ const list=await reviews.find({reviewerId:String(req.user._id)}).sort({createdAt:-1}).toArray(); res.json(list.map(r=>({...r,_id:String(r._id)}))); });
app.get("/api/reviews/seller/:sellerId", async(req,res)=>{ const list=await reviews.find({sellerId:String(req.params.sellerId)}).sort({createdAt:-1}).toArray(); const avg=list.length?list.reduce((a,r)=>a+r.rating,0)/list.length:0; res.json({items:list.map(r=>({...r,_id:String(r._id)})), averageRating:avg, count:list.length}); });
app.get("/api/reviews/listing/:listingId", async(req,res)=>{ const list=await reviews.find({listingId:String(req.params.listingId)}).sort({createdAt:-1}).toArray(); res.json(list.map(r=>({...r,_id:String(r._id)}))); });
app.get("/api/reviews/order/:orderId", requireAuth, async(req,res)=>{ const r=await reviews.findOne({orderId:String(req.params.orderId)}); res.json(r?{...r,_id:String(r._id)}:null); });
app.delete("/api/reviews/:id", requireAuth, async(req,res)=>{ const o=oid(req.params.id); const r=o&&await reviews.findOne({_id:o}); if(!r) return fail(res,404,"Review not found"); if(req.role!=="admin"&&String(r.reviewerId)!==String(req.user._id)) return fail(res,403,"Not allowed"); await reviews.deleteOne({_id:o}); res.json({success:true}); });
app.get("/api/admin/reviews", requireAuth, requireAdmin, async(req,res)=>{ const {page,limit,skip}=pageParams(req,20); const [items,total]=await Promise.all([reviews.find({}).sort({createdAt:-1}).skip(skip).limit(limit).toArray(),reviews.countDocuments({})]); res.json(paged(items.map(r=>({...r,_id:String(r._id)})),total,page,limit)); });

// ---------- notifications ----------
app.get("/api/notifications/mine", requireAuth, async(req,res)=>{ const list=await notifications.find({userId:String(req.user._id)}).sort({createdAt:-1}).limit(50).toArray(); res.json(list.map(n=>({...n,_id:String(n._id)}))); });
app.post("/api/notifications/read-all", requireAuth, async(req,res)=>{ await notifications.updateMany({userId:String(req.user._id),isRead:{$ne:true}},{$set:{isRead:true}}); res.json({success:true}); });
app.patch("/api/notifications/:id/read", requireAuth, async(req,res)=>{ const o=oid(req.params.id); await notifications.updateOne({_id:o,userId:String(req.user._id)},{$set:{isRead:true}}); res.json({success:true}); });

// ---------- newsletter ----------
app.post("/api/newsletter", rateLimit(10), async(req,res)=>{ const email=String(req.body?.email||"").trim().toLowerCase(); if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail(res,400,"Valid email required"); await subscribers.updateOne({email},{$setOnInsert:{email,createdAt:new Date()}},{upsert:true}); res.json({success:true,message:"Subscribed!"}); });

// ---------- admin users ----------
app.get("/api/admin/users", requireAuth, requireAdmin, async(req,res)=>{
  const f={}; if(req.query.role){ if(req.query.role==="seller") f.role={$in:["seller","vendor","teacher"]}; else if(req.query.role==="user") f.role={$in:["user","student",null]}; else f.role=String(req.query.role); }
  if(req.query.sellerStatus) f.sellerStatus=String(req.query.sellerStatus);
  if(req.query.search){ const rx={$regex:esc(req.query.search),$options:"i"}; f.$or=[{name:rx},{email:rx}]; }
  const {page,limit,skip}=pageParams(req,20); const [docs,total]=await Promise.all([users.find(f).sort({createdAt:-1}).skip(skip).limit(limit).toArray(),users.countDocuments(f)]);
  res.json(paged(docs.map(safeUser),total,page,limit));
});
app.get("/api/admin/users/:id", requireAuth, requireAdmin, async(req,res)=>{ const u=await users.findOne(userFilter(req.params.id)); if(!u) return fail(res,404,"User not found"); const uid=String(u._id); const [lc,oc,pc,apps]=await Promise.all([listings.countDocuments({sellerId:uid}),orders.countDocuments({$or:[{buyerId:uid},{sellerId:uid}]}),payments.countDocuments({buyerId:uid}),sellerApplications.find({userId:uid}).sort({createdAt:-1}).limit(5).toArray()]); res.json({user:safeUser(u),listings:lc,orders:oc,payments:pc,applications:apps}); });
app.post("/api/admin/users/:id/ban", requireAuth, requireAdmin, async(req,res)=>{ const r=await users.updateOne(userFilter(req.params.id),{$set:{isBanned:true}}); if(!r.matchedCount) return fail(res,404,"User not found"); res.json({success:true}); });
app.post("/api/admin/users/:id/unban", requireAuth, requireAdmin, async(req,res)=>{ const r=await users.updateOne(userFilter(req.params.id),{$set:{isBanned:false}}); if(!r.matchedCount) return fail(res,404,"User not found"); res.json({success:true}); });
app.post("/api/admin/users/:id/promote-seller", requireAuth, requireAdmin, async(req,res)=>{ const r=await users.updateOne(userFilter(req.params.id),{$set:{role:"seller",sellerStatus:"approved"}}); if(!r.matchedCount) return fail(res,404,"User not found"); await notify(req.params.id,"Seller approved","Admin promoted you to an approved seller.","seller"); res.json({success:true}); });
app.post("/api/admin/users/:id/suspend-seller", requireAuth, requireAdmin, async(req,res)=>{ const r=await users.updateOne(userFilter(req.params.id),{$set:{isBanned:true}}); res.json({success:true}); });

// ---------- analytics via aggregation ----------
async function monthlyAgg(coll, match, dateField="createdAt"){
  return coll.aggregate([{$match:match},{$group:{_id:{$dateToString:{format:"%Y-%m",date:`$${dateField}`}},count:{$sum:1},total:{$sum:{$ifNull:[`$${dateField==="amount"?"amount":"amount"}`,0]}}}},{$sort:{_id:1}},{$project:{month:"$_id",count:1,total:1,_id:0}}]).toArray().catch(()=>[]);
}
app.get("/api/admin/stats", requireAuth, requireAdmin, async(_req,res)=>{
  const [totalUsers,totalSellers,pendingSellers,approvedSellers,totalListings,totalOrders,paidAgg,statusAgg,catAgg,monthlyOrdersRaw,monthlyListingsRaw,monthlyRevenueRaw]=await Promise.all([
    users.countDocuments(), users.countDocuments({role:{$in:["seller","vendor","teacher"]}}), users.countDocuments({sellerStatus:"pending"}), users.countDocuments({sellerStatus:"approved"}),
    listings.countDocuments(), orders.countDocuments(),
    payments.aggregate([{$match:{status:"paid"}},{$group:{_id:null,total:{$sum:"$amount"},count:{$sum:1}}}]).toArray(),
    listings.aggregate([{$group:{_id:"$status",count:{$sum:1}}}]).toArray(),
    listings.aggregate([{$match:{status:{$in:["approved","active"]}}},{$group:{_id:"$category",count:{$sum:1}}},{$sort:{count:-1}},{$limit:6}]).toArray(),
    orders.aggregate([{$group:{_id:{$dateToString:{format:"%Y-%m",date:"$createdAt"}},count:{$sum:1}}},{$sort:{_id:1}}]).toArray().catch(()=>[]),
    listings.aggregate([{$group:{_id:{$dateToString:{format:"%Y-%m",date:"$createdAt"}},count:{$sum:1}}},{$sort:{_id:1}}]).toArray().catch(()=>[]),
    orders.aggregate([{$match:{paymentStatus:"paid"}},{$group:{_id:{$dateToString:{format:"%Y-%m",date:"$createdAt"}},total:{$sum:"$amount"},count:{$sum:1}}},{$sort:{_id:1}}]).toArray().catch(()=>[]),
  ]);
  const pendingApps=await sellerApplications.countDocuments({status:"pending"});
  res.json({ totalUsers,totalSellers,pendingSellers:pendingSellers+0,pendingSellerApplications:pendingApps,approvedSellers,totalListings,totalOrders,totalRevenue:(paidAgg[0]?.total||0)/100, revenueCents:paidAgg[0]?.total||0, paidPayments:paidAgg[0]?.count||0, listingStatusDistribution:statusAgg, popularCategories:catAgg, monthlyOrders:monthlyOrdersRaw.map(x=>({month:x._id,count:x.count})), monthlyListings:monthlyListingsRaw.map(x=>({month:x._id,count:x.count})), monthlyRevenue:monthlyRevenueRaw.map(x=>({month:x._id,total:x.total,count:x.count})) });
});
app.get("/api/dashboard/stats", requireAuth, async(req,res)=>{
  const uid=String(req.user._id); const role=req.role;
  if(role==="admin"){
    const [totalUsers,totalSellers,totalListings,totalOrders]=await Promise.all([users.countDocuments(),users.countDocuments({role:{$in:["seller","vendor"]}}),listings.countDocuments(),orders.countDocuments()]);
    const rev=await orders.aggregate([{$match:{paymentStatus:"paid"}},{$group:{_id:null,total:{$sum:"$amount"}}}]).toArray().catch(()=>[]);
    const monthlyOrders=await orders.aggregate([{$group:{_id:{$dateToString:{format:"%Y-%m",date:"$createdAt"}},count:{$sum:1}}},{$sort:{_id:1}}]).toArray().catch(()=>[]);
    const monthlyListings=await listings.aggregate([{$group:{_id:{$dateToString:{format:"%Y-%m",date:"$createdAt"}},count:{$sum:1}}},{$sort:{_id:1}}]).toArray().catch(()=>[]);
    const revMonthly=await orders.aggregate([{$match:{paymentStatus:"paid"}},{$group:{_id:{$dateToString:{format:"%Y-%m",date:"$createdAt"}},total:{$sum:"$amount"}}},{$sort:{_id:1}}]).toArray().catch(()=>[]);
    const recentOrders=await orders.find({}).sort({createdAt:-1}).limit(5).toArray();
    return res.json({role,totalUsers,totalSellers,pendingSellers:await users.countDocuments({sellerStatus:"pending"}),pendingSellerApplications:await sellerApplications.countDocuments({status:"pending"}),approvedSellers:await users.countDocuments({sellerStatus:"approved"}),totalListings,totalOrders,totalRevenue:rev[0]?.total||0,monthlyOrders:monthlyOrders.map(x=>({month:x._id,count:x.count})),monthlyListings:monthlyListings.map(x=>({month:x._id,count:x.count})),monthlyRevenue:revMonthly.map(x=>({month:x._id,total:x.total})),recentOrders:recentOrders.map(orderShape)});
  }
  if(role==="seller"){
    const [byStatus,salesAgg,monthly,recentOrders,pendingShipments]=await Promise.all([
      listings.aggregate([{$match:{sellerId:uid}},{$group:{_id:"$status",count:{$sum:1}}}]).toArray(),
      orders.aggregate([{$match:{sellerId:uid,paymentStatus:"paid"}},{$group:{_id:null,total:{$sum:"$amount"},count:{$sum:1}}}]).toArray(),
      orders.aggregate([{$match:{sellerId:uid}},{$group:{_id:{$dateToString:{format:"%Y-%m",date:"$createdAt"}},count:{$sum:1},total:{$sum:"$amount"}}},{$sort:{_id:1}}]).toArray().catch(()=>[]),
      orders.find({sellerId:uid}).sort({createdAt:-1}).limit(5).toArray(),
      orders.countDocuments({sellerId:uid,status:"confirmed"}),
    ]);
    const map=Object.fromEntries(byStatus.map(x=>[x._id,x.count]));
    const totalOrders=await orders.countDocuments({sellerId:uid});
    return res.json({role,sellerStatus:req.user.sellerStatus||null,totalListings:byStatus.reduce((a,x)=>a+x.count,0),activeListings:(map.approved||0)+(map.active||0),pendingListings:map.pending||0,soldListings:map.sold||0,rejectedListings:map.rejected||0,totalOrders,totalSales:salesAgg[0]?.count||0,totalRevenue:salesAgg[0]?.total||0,pendingShipments,monthlySales:monthly.map(x=>({month:x._id,count:x.count,total:x.total})),recentOrders:recentOrders.map(orderShape)});
  }
  const [spentAgg,recentOrders,myReviews]=await Promise.all([
    orders.aggregate([{$match:{buyerId:uid,paymentStatus:"paid"}},{$group:{_id:null,total:{$sum:"$amount"},count:{$sum:1}}}]).toArray(),
    orders.find({buyerId:uid}).sort({createdAt:-1}).limit(5).toArray(),
    reviews.find({reviewerId:uid}).sort({createdAt:-1}).limit(5).toArray(),
  ]);
  return res.json({role,totalOrders:await orders.countDocuments({buyerId:uid}),totalSpent:spentAgg[0]?.total||0,wishlistCount:wishIds(req.user).length,recentOrders:recentOrders.map(orderShape),recentReviews:myReviews.map(r=>({...r,_id:String(r._id)}))});
});
app.get("/api/stats", async(_req,res)=>{ const [totalListings,vendors,totalOrders,totalCategories]=await Promise.all([listings.countDocuments({status:{$in:["approved","active"]}}),users.countDocuments({role:{$in:["seller","vendor"]},sellerStatus:"approved"}),orders.countDocuments(),categories.countDocuments({isActive:{$ne:false}})]); res.json({totalProducts:totalListings,totalListings,vendors,sellers:vendors,totalOrders,totalCategories}); });

// ---------- AI assistant (Gemini server-side, grounded in real listings) ----------
function geminiKey(){ return process.env.GEMINI_API_KEY||process.env.GOOGLE_GEMINI_API_KEY||process.env.NEXT_PUBLIC_GEMNI_API_KEY||process.env.NEXT_PUBLIC_GEMINI_API_KEY||""; }
app.post("/api/ai/chat", rateLimit(20), async(req,res)=>{
  const msgs=Array.isArray(req.body?.messages)?req.body.messages:[];
  const lastUser=String(req.body?.message||msgs.filter(m=>m.role==="user").slice(-1)[0]?.content||"").trim();
  if(!lastUser) return fail(res,400,"Message required");
  const text=lastUser.toLowerCase();
  // --- server-side search grounding ---
  const priceMatch=text.match(/(?:under|below|max|upto|budget(?: of)?)\s*(\d[\d,]*)/) || text.match(/(\d[\d,]*)\s*(?:tk|bdt|taka)/);
  const maxPrice=priceMatch?Number(priceMatch[1].replace(/,/g,"")):null;
  const locations=["dhaka","chittagong","chatto gram","sylhet","khulna","rajshahi","barishal","rangpur","mymensingh","cumilla","gazipur","narayanganj"];
  const loc=locations.find(l=>text.includes(l));
  const f={status:{$in:["approved","active"]}};
  if(maxPrice) f.price={$lte:maxPrice};
  if(loc) f.location={$regex:esc(loc.split(" ")[0]),$options:"i"};
  const words=lastUser.replace(/[^a-zA-Z0-9 ]/g," ").split(/\s+/).filter(w=>w.length>2 && !["need","want","looking","find","show","please","under","below","used","the","for","with","and","bdt","taka","dollars"].includes(w.toLowerCase()));
  if(words.length) f.$or=[{title:{$regex:words.map(esc).join("|"),$options:"i"}},{description:{$regex:words.map(esc).join("|"),$options:"i"}},{category:{$regex:words.map(esc).join("|"),$options:"i"}}];
  let found=await listings.find(f).sort({views:-1,createdAt:-1}).limit(6).toArray().catch(()=>[]);
  if(!found.length && (words.length||loc||maxPrice)){ const f2={status:{$in:["approved","active"]}}; if(maxPrice) f2.price={$lte:maxPrice}; found=await listings.find(f2).sort({createdAt:-1}).limit(6).toArray().catch(()=>[]); }
  const enriched=await enrich(found);
  const publicListings=enriched.map(l=>({id:String(l._id),title:l.title,price:l.price,category:l.categoryName||l.category,condition:l.condition,location:l.location,description:String(l.description||"").slice(0,160),image:l.image||l.images?.[0]}));
  const key=geminiKey();
  if(key){
    try{
      const history=msgs.slice(-6).map(m=>({role:m.role==="assistant"?"model":"user",parts:[{text:String(m.content||"").slice(0,1500)}]}));
      const prompt=`You are Bechedaw Assistant, a helpful shopping assistant for Bechedaw.com (Bangladesh second-hand marketplace). Answer helpfully and concisely. ONLY recommend products from this real database list. Never invent products, prices or availability. If nothing matches, say so and suggest categories/budget tips. Real listings JSON:\n${JSON.stringify(publicListings)}\n\nUser: ${lastUser}`;
      const models=[...new Set([process.env.GEMINI_MODEL,"gemini-3.5-flash-lite","gemini-3.1-flash-lite","gemini-flash-latest"].filter(Boolean))];
      let reply=null, lastErr=null;
      for (const model of models) {
        try {
          const r=await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${model}:generateContent?key=${encodeURIComponent(key)}`,{method:"POST",headers:{"Content-Type":"application/json"},signal:AbortSignal.timeout(15000),body:JSON.stringify({contents:[...history,{role:"user",parts:[{text:prompt}]}],generationConfig:{temperature:0.4,maxOutputTokens:600}})});
          const j=await r.json().catch(()=>({}));
          const text=j?.candidates?.[0]?.content?.parts?.map(p=>p.text||"").join("").trim();
          if(r.ok&&text){ reply=text; break; }
          lastErr=new Error(j?.error?.message||"Gemini failed");
        } catch(e){ lastErr=e; }
      }
      if(!reply) throw lastErr||new Error("Gemini failed");
      return res.json({success:true,reply,listings:enriched.map(l=>({...l,_id:String(l._id)})),source:"gemini"});
    }catch(e){ console.error("Gemini failed, using grounded fallback:",e?.message); }
  }
  // Grounded fallback (no invented products)
  let reply;
  const isFaq=/ship|deliver|pay|payment|review|sell|seller|refund/.test(text);
  if(publicListings.length) reply=`I found ${publicListings.length} real listing(s)${maxPrice?` under ৳${maxPrice.toLocaleString()}`:""}${loc?` in ${loc}`:""}: ${publicListings.map(l=>`${l.title} — ৳${Number(l.price).toLocaleString()} (${l.condition}, ${l.location})`).join(" · ")}. Tap a card to view details.`;
  else if(isFaq) reply="On Bechedaw: buyers pay securely via Stripe checkout (price is taken from the listing, verified by our server), sellers ship confirmed orders, buyers mark delivered, then can leave one review per delivered order. Sellers must be admin-approved before listing. Want help finding something? Tell me a product, budget and city.";
  else reply="I couldn't find an exact match in approved listings right now. Try browsing categories on the Browse page, or tell me a different keyword, budget (e.g. 'under 30000 taka') or city like Dhaka.";
  res.json({success:true,reply,listings:enriched.map(l=>({...l,_id:String(l._id)})),source:"grounded-search"});
});

// legacy / compat redirects
app.get("/dashboard", (req,res)=>res.redirect(302,`${CLIENT}${req.originalUrl}`));

app.use((err,_req,res,_next)=>{ console.error("Unhandled",err?.message); if(res.headersSent) return; res.status(err?.status||500).json({success:false,message:err?.message||"Server error"}); });
connectDb().then(()=>console.log("MongoDB connected")).catch(e=>console.error("Initial DB failed (retry on request):",e?.message));
if(!process.env.VERCEL){
  const server=app.listen(PORT,()=>console.log(`Bechedaw API on ${PORT} (auth ${AUTH_BASE}/api/auth)`));
  server.on("error",(e)=>{
    if(e?.code==="EADDRINUSE"){
      console.error(`\n[error] Port ${PORT} is already in use — another server is already running (this is the crash in the screenshot).`);
      console.error(`[error] Stop it (Ctrl+C in its terminal, or run: Stop-Process -Id (Get-NetTCPConnection -LocalPort ${PORT} -State Listen).OwningProcess), then run 'npm run dev' again. Or set PORT=8001 in .env.`);
      process.exit(1);
    }
    throw e;
  });
}
export default app;
