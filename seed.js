/**
 * seed.js — Bechedaw DB seed + data repair (Express JWT auth / MongoDB ObjectId everywhere).
 *
 * Run: node seed.js
 *
 * What it does:
 *  - Upserts required accounts (admin, 2 buyers, 2 approved sellers, 1 pending seller)
 *    with bcrypt password hashes and stable MongoDB ObjectIds.
 *  - Upserts 6 stable categories (including 670000000000000000000056 "Home & Living").
 *  - Ensures user 670000000000000000000003 ("Karim Store", seller/approved) exists.
 *  - Repairs existing listings: replaces invalid/missing categoryId or sellerId refs,
 *    and removes base64 data-URI images.
 *  - Upserts sample listings bound to valid categoryId + sellerId (no base64 images).
 */
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import bcrypt from "bcryptjs";

const uri = process.env.MONGODB_URI;
if (!uri) {
  console.error("MONGODB_URI is required");
  process.exit(1);
}

const client = new MongoClient(uri);
const db = client.db("bechopuration-db");
const Users = db.collection("users");
const Categories = db.collection("categories");
const Listings = db.collection("listings");

const PLACEHOLDER = "https://images.unsplash.com/photo-1594620302200-9a762244a156?w=800";
const IMG = {
  phone: "https://images.unsplash.com/photo-1511707171634-5f897ff02aa9?w=800",
  laptop: "https://images.unsplash.com/photo-1496181133206-80ce9b88a853?w=800",
  bike: "https://images.unsplash.com/photo-1485965120184-e220f721d03e?w=800",
  sofa: "https://images.unsplash.com/photo-1555041469-a586c61ea9bc?w=800",
  book: "https://images.unsplash.com/photo-1512820790803-83ca734da794?w=800",
  shoes: "https://images.unsplash.com/photo-1542291026-7eec264c27ff?w=800",
  lamp: "https://images.unsplash.com/photo-1507473885765-e6ed057f782c?w=800",
  guitar: "https://images.unsplash.com/photo-1511379938547-c1f69419868d?w=800",
};

const CATEGORIES = [
  { _id: "670000000000000000000051", name: "Electronics", icon: "Laptop", image: "", description: "Phones, laptops, gadgets and more", isActive: true },
  { _id: "670000000000000000000052", name: "Fashion", icon: "Shirt", image: "", description: "Clothing, shoes and accessories", isActive: true },
  { _id: "670000000000000000000053", name: "Mobile Phones", icon: "Smartphone", image: "", description: "Used and new mobile phones", isActive: true },
  { _id: "670000000000000000000054", name: "Books & Education", icon: "BookOpen", image: "", description: "Books, notes and study materials", isActive: true },
  { _id: "670000000000000000000055", name: "Sports & Outdoors", icon: "Bike", image: "", description: "Bicycles, fitness and outdoor gear", isActive: true },
  { _id: "670000000000000000000056", name: "Home & Living", icon: "Sofa", image: "", description: "Furniture, decor and home essentials", isActive: true },
];

async function hash(password) {
  return bcrypt.hash(password, 10);
}

async function seedUsers() {
  const now = new Date();
  const passwordHash = await hash("Admin123");
  const buyerHash = await hash("Buyer123");
  const sellerHash = await hash("Seller123");

  const users = [
    {
      _id: "670000000000000000000001",
      name: "Bechedaw Admin",
      email: "admin@bechedaw.com",
      passwordHash,
      role: "admin",
      sellerStatus: "none",
      profileImage: "", phone: "", address: "",
      businessName: "", businessDescription: "",
    },
    {
      _id: "670000000000000000000002",
      name: "Rahim Uddin",
      email: "buyer1@bechedaw.com",
      passwordHash: buyerHash,
      role: "user",
      sellerStatus: "none",
      profileImage: "", phone: "01700000001", address: "Dhanmondi, Dhaka",
      businessName: "", businessDescription: "",
    },
    {
      _id: "670000000000000000000003",
      name: "Karim Store",
      email: "seller1@bechedaw.com",
      passwordHash: sellerHash,
      role: "seller",
      sellerStatus: "approved",
      profileImage: "", phone: "01700000002", address: "Mirpur, Dhaka",
      businessName: "Karim Store", businessDescription: "Trusted pre-owned electronics and home goods.",
    },
    {
      _id: "670000000000000000000004",
      name: "Nusrat Jahan",
      email: "buyer2@bechedaw.com",
      passwordHash: buyerHash,
      role: "user",
      sellerStatus: "none",
      profileImage: "", phone: "01700000003", address: "Uttara, Dhaka",
      businessName: "", businessDescription: "",
    },
    {
      _id: "670000000000000000000005",
      name: "Dhaka Gadget Hub",
      email: "seller2@bechedaw.com",
      passwordHash: sellerHash,
      role: "seller",
      sellerStatus: "approved",
      profileImage: "", phone: "01700000004", address: "Banani, Dhaka",
      businessName: "Dhaka Gadget Hub", businessDescription: "Quality gadgets, bicycles and books.",
    },
    {
      _id: "670000000000000000000006",
      name: "Pending Seller",
      email: "pending@bechedaw.com",
      passwordHash: sellerHash,
      role: "seller",
      sellerStatus: "pending",
      profileImage: "", phone: "01700000005", address: "Chattogram",
      businessName: "Pending Seller Shop", businessDescription: "Awaiting admin approval.",
    },
  ];

  for (const u of users) {
    const { _id, ...rest } = u;
    await Users.updateOne(
      { _id: new ObjectId(_id) },
      {
        $set: { ...rest, banned: false, updatedAt: now },
        $setOnInsert: { wishlist: [], createdAt: now },
      },
      { upsert: true }
    );
  }
  return users;
}

async function seedCategories() {
  const now = new Date();
  for (const c of CATEGORIES) {
    const { _id, ...rest } = c;
    await Categories.updateOne(
      { _id: new ObjectId(_id) },
      { $set: { ...rest, updatedAt: now }, $setOnInsert: { createdAt: now } },
      { upsert: true }
    );
  }
}

async function repairExistingData() {
  // Ensure legacy hardcoded references exist (already upserted above, defensive).
  await Users.updateOne(
    { _id: new ObjectId("670000000000000000000003") },
    { $setOnInsert: { createdAt: new Date() } },
    { upsert: true }
  );

  // 1) Remove base64 data URI images from listings.
  const base64Result = await Listings.updateMany(
    { images: { $regex: "^data:image" } },
    { $set: { images: [PLACEHOLDER], updatedAt: new Date() } }
  );
  if (base64Result.modifiedCount) console.log(`Replaced base64 image arrays in ${base64Result.modifiedCount} listing(s)`);

  // Also replace single string image fields that are data URIs.
  const singleResult = await Listings.updateMany(
    { imageUrl: { $regex: "^data:image" } },
    [{ $set: { imageUrl: PLACEHOLDER, updatedAt: new Date() } }]
  );
  if (singleResult.modifiedCount) console.log(`Replaced base64 imageUrl in ${singleResult.modifiedCount} listing(s)`);

  // 2) Fix listings whose categoryId doesn't exist in categories.
  const validCatIds = (await Categories.find({}, { projection: { _id: 1 } }).toArray()).map((c) => String(c._id));
  const catSet = new Set(validCatIds);
  const defaultCatId = new ObjectId(validCatIds[0] || "670000000000000000000051");

  const listingCats = await Listings.distinct("categoryId");
  for (const catId of listingCats) {
    const key = catId ? String(catId) : "";
    if (!key || !catSet.has(key)) {
      const res = await Listings.updateMany(
        { categoryId: catId ?? null },
        { $set: { categoryId: defaultCatId, updatedAt: new Date() } }
      );
      console.log(`Fixed ${res.modifiedCount} listing(s) with missing categoryId ${key || "(null)"}`);
    }
  }

  // 3) Fix listings whose sellerId doesn't exist in users.
  const validSellerIds = (await Users.find({}, { projection: { _id: 1 } }).toArray()).map((u) => String(u._id));
  const sellerSet = new Set(validSellerIds);
  const defaultSellerId = new ObjectId("670000000000000000000003");

  const listingSellers = await Listings.distinct("sellerId");
  for (const sellerId of listingSellers) {
    const key = sellerId ? String(sellerId) : "";
    if (!key || !sellerSet.has(key)) {
      const res = await Listings.updateMany(
        { sellerId: sellerId ?? null },
        { $set: { sellerId: defaultSellerId, updatedAt: new Date() } }
      );
      console.log(`Fixed ${res.modifiedCount} listing(s) with missing sellerId ${key || "(null)"}`);
    }
  }
}

async function seedListings() {
  const now = new Date();
  const listings = [
    {
      _id: "670000000000000000000401",
      title: "iPhone 13 128GB — Blue (Used)",
      description: "Well maintained iPhone 13 with original box and charger. Battery health 87%. No scratches on screen.",
      price: 52000, categoryId: "670000000000000000000053", condition: "Used", location: "Dhaka",
      images: [IMG.phone], sellerId: "670000000000000000000003", status: "approved", featured: true,
    },
    {
      _id: "670000000000000000000402",
      title: "Dell XPS 13 Laptop 16GB RAM",
      description: "Lightweight 13-inch ultrabook, Intel i7, 512GB SSD. Perfect for students and developers.",
      price: 78000, categoryId: "670000000000000000000051", condition: "Like New", location: "Dhaka",
      images: [IMG.laptop], sellerId: "670000000000000000000003", status: "approved", featured: true,
    },
    {
      _id: "670000000000000000000403",
      title: "Mountain Bike 21-Speed",
      description: "Durable alloy frame mountain bike with disc brakes. Recently serviced and ready to ride.",
      price: 12500, categoryId: "670000000000000000000055", condition: "Used", location: "Chattogram",
      images: [IMG.bike], sellerId: "670000000000000000000005", status: "approved", featured: true,
    },
    {
      _id: "670000000000000000000404",
      title: "3-Seater Fabric Sofa — Grey",
      description: "Comfortable modern fabric sofa, minor wear on armrest, no stains or tears. Pickup from Mirpur.",
      price: 18000, categoryId: "670000000000000000000056", condition: "Used", location: "Dhaka",
      images: [IMG.sofa], sellerId: "670000000000000000000003", status: "approved", featured: true,
    },
    {
      _id: "670000000000000000000405",
      title: "HSC & Admission Physics Books Bundle",
      description: "Complete set of physics textbooks and admission guides. Clean pages, minimal highlighting.",
      price: 1500, categoryId: "670000000000000000000054", condition: "Used", location: "Rajshahi",
      images: [IMG.book], sellerId: "670000000000000000000005", status: "approved", featured: false,
    },
    {
      _id: "670000000000000000000406",
      title: "Nike Running Shoes — Size 42",
      description: "Original Nike running shoes, worn only a few times. Size 42 EU, light grey.",
      price: 4200, categoryId: "670000000000000000000052", condition: "Like New", location: "Sylhet",
      images: [IMG.shoes], sellerId: "670000000000000000000003", status: "approved", featured: false,
    },
    {
      _id: "670000000000000000000407",
      title: "Modern LED Study Lamp",
      description: "Adjustable desk lamp with warm/cool light modes. Great for late-night study sessions.",
      price: 1200, categoryId: "670000000000000000000056", condition: "New", location: "Dhaka",
      images: [IMG.lamp], sellerId: "670000000000000000000005", status: "approved", featured: false,
    },
    {
      _id: "670000000000000000000408",
      title: "Acoustic Guitar with Bag",
      description: "Full-size acoustic guitar with padded bag and extra strings. Good sound, slight cosmetic wear.",
      price: 8500, categoryId: "670000000000000000000051", condition: "Used", location: "Khulna",
      images: [IMG.guitar], sellerId: "670000000000000000000003", status: "approved", featured: false,
    },
  ];

  for (const l of listings) {
    const { _id, categoryId, sellerId, ...rest } = l;
    await Listings.updateOne(
      { _id: new ObjectId(_id) },
      {
        $set: {
          ...rest,
          categoryId: new ObjectId(categoryId),
          sellerId: new ObjectId(sellerId),
          updatedAt: now,
        },
        $setOnInsert: { views: 0, createdAt: now },
      },
      { upsert: true }
    );
  }
}

async function main() {
  await client.connect();
  console.log("Connected to MongoDB (bechopuration-db)");

  await seedUsers();
  await seedCategories();
  await repairExistingData();
  await seedListings();

  console.log("\nSeed complete. Login accounts:");
  console.log("  Admin:          admin@bechedaw.com   / Admin123");
  console.log("  Buyer 1:        buyer1@bechedaw.com  / Buyer123");
  console.log("  Buyer 2:        buyer2@bechedaw.com  / Buyer123");
  console.log("  Seller 1:       seller1@bechedaw.com / Seller123  (Karim Store, approved)");
  console.log("  Seller 2:       seller2@bechedaw.com / Seller123  (Dhaka Gadget Hub, approved)");
  console.log("  Pending seller: pending@bechedaw.com / Seller123");
  console.log("  Categories:     6 upserted (incl. 670000000000000000000056 Home & Living)");
  console.log("  Sample listings: 8 upserted (approved, valid category/seller, no base64 images)");
}

main()
  .catch((err) => {
    console.error("Seed failed:", err);
    process.exitCode = 1;
  })
  .finally(async () => {
    await client.close();
  });
