import express from 'express';
import { MongoClient, ObjectId } from 'mongodb';
import 'dotenv/config';
import cors from 'cors';
import helmet from 'helmet';
import morgan from 'morgan';
import { rateLimit } from 'express-rate-limit';
import bcrypt from 'bcryptjs';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import crypto from 'crypto';

/* ======================== CONFIG ======================== */

const app = express();
const PORT = process.env.PORT || 8000;

const JWT_SECRET = process.env.JWT_SECRET || 'dev_only_change_me';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '7d';
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || 'http://localhost:3000';
const EXTRA_ORIGINS = (process.env.EXTRA_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
const GEMINI_API_KEY = process.env.GEMINI_API_KEY || '';
// Default to gemini-2.0-flash; allow env override (e.g. gemini-1.5-flash).
const GEMINI_MODEL = process.env.GEMINI_MODEL || 'gemini-2.0-flash';
const STRIPE_SECRET_KEY = process.env.STRIPE_SECRET_KEY || '';
const STRIPE_WEBHOOK_SECRET = process.env.STRIPE_WEBHOOK_SECRET || '';
// Shared secret for mock/partner payment callbacks. In production Stripe webhooks
// should verify with STRIPE_WEBHOOK_SECRET via stripe.webhooks.constructEvent instead.
const PAYMENT_CALLBACK_SECRET = process.env.PAYMENT_CALLBACK_SECRET || '';

const jwtSecretKey = new TextEncoder().encode(JWT_SECRET);

/* ======================== DB CONNECTION ======================== */

const client = new MongoClient(process.env.MONGODB_URI);

export async function connectToMongoDB() {
  try {
    await client.connect();
    console.log('You successfully connected to MongoDB!');
    return client;
  } catch (err) {
    console.error('MongoDB connection failed:', err);
    // Fail fast: never start the server with an undefined client.
    process.exit(1);
  }
}

let db, Users, Categories, Listings, Orders, Payments, Reviews, SellerApplications;

async function initCollections() {
  const mongoClient = await connectToMongoDB();
  db = mongoClient.db('bechopuration-db');
  Users = db.collection('users');
  Categories = db.collection('categories');
  Listings = db.collection('listings');
  Orders = db.collection('orders');
  Payments = db.collection('payments');
  Reviews = db.collection('reviews');
  SellerApplications = db.collection('sellerApplications');
}

async function ensureIndexes() {
  await Promise.all([
    Users.createIndex({ email: 1 }, { unique: true }),
    Listings.createIndex({ title: 'text', description: 'text' }),
    Listings.createIndex({ sellerId: 1 }),
    Listings.createIndex({ status: 1 }),
    Listings.createIndex({ categoryId: 1 }),
    Orders.createIndex({ buyerId: 1 }),
    Orders.createIndex({ sellerId: 1 }),
    Orders.createIndex({ listingId: 1 }),
    Orders.createIndex({ status: 1 }),
    Payments.createIndex({ transactionId: 1 }, { unique: true }),
    Payments.createIndex({ orderId: 1 }, { unique: true }),
    Payments.createIndex({ status: 1 }),
    Reviews.createIndex({ orderId: 1 }, { unique: true }),
    Reviews.createIndex({ sellerId: 1 }),
    SellerApplications.createIndex({ userId: 1 }),
    SellerApplications.createIndex({ status: 1 }),
  ]);
}

/* ======================== ERROR + RESPONSE HELPERS ======================== */

class ApiError extends Error {
  constructor(statusCode, message, errors = []) {
    super(message);
    this.statusCode = statusCode;
    this.errors = errors;
  }
  static badRequest(message, errors) { return new ApiError(400, message, errors); }
  static unauthorized(message = 'Unauthorized') { return new ApiError(401, message); }
  static forbidden(message = 'Forbidden') { return new ApiError(403, message); }
  static notFound(message = 'Not found') { return new ApiError(404, message); }
  static conflict(message) { return new ApiError(409, message); }
  static tooMany(message = 'Too many requests') { return new ApiError(429, message); }
  static badGateway(message = 'Bad gateway') { return new ApiError(502, message); }
}

function sendSuccess(res, { message = 'OK', data = null, statusCode = 200 } = {}) {
  return res.status(statusCode).json({ success: true, message, data });
}
function sendError(res, { message = 'Something went wrong', errors = [], statusCode = 500 } = {}) {
  return res.status(statusCode).json({ success: false, message, errors });
}
function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}
function toObjectId(id) {
  if (!ObjectId.isValid(id)) throw ApiError.badRequest('Invalid id');
  return new ObjectId(id);
}
function toPublicUser(user) {
  return {
    id: user._id,
    name: user.name,
    email: user.email,
    profileImage: user.profileImage || '',
    phone: user.phone || '',
    address: user.address || '',
    role: user.role,
    sellerStatus: user.sellerStatus || 'none',
    businessName: user.businessName || '',
    businessDescription: user.businessDescription || '',
    wishlist: user.wishlist || [],
    banned: Boolean(user.banned),
    createdAt: user.createdAt,
  };
}

/* ======================== AUTH / ROLE MIDDLEWARE ======================== */

async function signToken(payload, expiresIn = JWT_EXPIRES_IN) {
  return new SignJWT(payload)
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(expiresIn)
    .sign(jwtSecretKey);
}

const auth = asyncHandler(async (req, res, next) => {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) throw ApiError.unauthorized('Missing bearer token');
  const token = header.split(' ')[1];

  let payload;
  try {
    ({ payload } = await jwtVerify(token, jwtSecretKey));
  } catch {
    throw ApiError.unauthorized('Invalid or expired token');
  }

  // Security: role/sellerStatus/banned are read from DB, NOT from the token,
  // so admin approval/ban takes effect immediately even with an old token.
  let userId;
  try {
    userId = toObjectId(payload.sub);
  } catch {
    // Fix 11: invalid sub must be treated as an auth failure (401), not a bad request (400).
    throw ApiError.unauthorized('Invalid token');
  }
  const user = await Users.findOne({ _id: userId });
  if (!user || user.banned) throw ApiError.unauthorized('Account is unavailable');

  req.user = {
    id: user._id.toString(),
    role: user.role,
    sellerStatus: user.sellerStatus || 'none',
    banned: Boolean(user.banned),
  };
  next();
});

// Fix 2/11: optional auth for public endpoints that need owner/admin visibility.
// Never throws when the Authorization header is missing; DOES throw 401 for a present but invalid token.
const optionalAuth = asyncHandler(async (req, res, next) => {
  const header = req.headers.authorization;
  if (!header?.startsWith('Bearer ')) return next();
  const token = header.split(' ')[1];

  let payload;
  try {
    ({ payload } = await jwtVerify(token, jwtSecretKey));
  } catch {
    throw ApiError.unauthorized('Invalid or expired token');
  }

  let userId;
  try {
    userId = toObjectId(payload.sub);
  } catch {
    // Fix 11: invalid sub must be treated as an auth failure (401), not a bad request (400).
    throw ApiError.unauthorized('Invalid token');
  }
  const user = await Users.findOne({ _id: userId });
  if (!user || user.banned) throw ApiError.unauthorized('Account is unavailable');

  // Security: role/sellerStatus/banned sourced from DB, not token.
  req.user = {
    id: user._id.toString(),
    role: user.role,
    sellerStatus: user.sellerStatus || 'none',
    banned: Boolean(user.banned),
  };
  next();
});

function requireRole(...roles) {
  return (req, res, next) => {
    if (!req.user || !roles.includes(req.user.role)) {
      return next(ApiError.forbidden(`Requires role: ${roles.join(' or ')}`));
    }
    next();
  };
}

function requireApprovedSeller(req, res, next) {
  if (req.user?.role !== 'seller' || req.user?.sellerStatus !== 'approved') {
    return next(ApiError.forbidden('Requires an approved seller account'));
  }
  next();
}

/* ======================== RATE LIMITERS ======================== */

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false });
const aiLimiter = rateLimit({ windowMs: 60 * 1000, max: 20, standardHeaders: true, legacyHeaders: false });
const paymentLimiter = rateLimit({ windowMs: 60 * 1000, max: 30, standardHeaders: true, legacyHeaders: false });

/* ======================== AUTH MODULE ======================== */

const registerSchema = z.object({
  name: z.string().min(2),
  email: z.string().email(),
  password: z.string().min(6).regex(/[A-Z]/, 'needs an uppercase letter').regex(/[a-z]/, 'needs a lowercase letter'),
  profileImage: z.string().optional(),
  role: z.enum(['user', 'seller']).default('user'),
});
const loginSchema = z.object({ email: z.string().email(), password: z.string().min(1) });

async function issueToken(user) {
  const token = await signToken({ sub: user._id.toString(), role: user.role, sellerStatus: user.sellerStatus });
  return { token, user: toPublicUser(user) };
}

const authRouter = express.Router();

authRouter.post('/register', authLimiter, asyncHandler(async (req, res) => {
  const input = registerSchema.parse(req.body);
  const existing = await Users.findOne({ email: input.email });
  if (existing) throw ApiError.conflict('Email is already registered');

  const passwordHash = await bcrypt.hash(input.password, 10);
  const now = new Date();
  const doc = {
    name: input.name,
    email: input.email,
    passwordHash,
    profileImage: input.profileImage || '',
    phone: '',
    address: '',
    role: input.role,
    sellerStatus: input.role === 'seller' ? 'pending' : 'none',
    businessName: '',
    businessDescription: '',
    wishlist: [],
    banned: false,
    createdAt: now,
    updatedAt: now,
  };
  const { insertedId } = await Users.insertOne(doc);
  sendSuccess(res, { message: 'Account created', data: await issueToken({ ...doc, _id: insertedId }), statusCode: 201 });
}));

authRouter.post('/login', authLimiter, asyncHandler(async (req, res) => {
  const input = loginSchema.parse(req.body);
  const user = await Users.findOne({ email: input.email });
  if (!user || user.banned) throw ApiError.unauthorized('Invalid email or password');
  const valid = await bcrypt.compare(input.password, user.passwordHash);
  if (!valid) throw ApiError.unauthorized('Invalid email or password');
  sendSuccess(res, { message: 'Logged in', data: await issueToken(user) });
}));

authRouter.post('/logout', auth, asyncHandler(async (req, res) => {
  // Stateless JWT: client discards the token. Add a blocklist collection for server-side revocation.
  sendSuccess(res, { message: 'Logged out' });
}));

authRouter.get('/me', auth, asyncHandler(async (req, res) => {
  const user = await Users.findOne({ _id: toObjectId(req.user.id) });
  if (!user) throw ApiError.notFound('User not found');
  sendSuccess(res, { data: toPublicUser(user) });
}));

/* ======================== CATEGORIES MODULE ======================== */

const categorySchema = z.object({
  name: z.string().min(2),
  description: z.string().optional().default(''),
  image: z.string().optional().default(''),
  isActive: z.boolean().optional().default(true),
});

const categoriesRouter = express.Router();

categoriesRouter.get('/', asyncHandler(async (req, res) => {
  const items = await Categories.find({ isActive: true }).sort({ name: 1 }).toArray();
  sendSuccess(res, { data: items });
}));

// Public categories with listing counts (for home/categories pages).
categoriesRouter.get('/public', asyncHandler(async (req, res) => {
  const items = await Categories.aggregate([
    { $match: { isActive: true } },
    { $sort: { name: 1 } },
    {
      $lookup: {
        from: 'listings',
        let: { catId: '$_id' },
        pipeline: [
          { $match: { $expr: { $and: [{ $eq: ['$categoryId', '$$catId'] }, { $eq: ['$status', 'approved'] }] } } },
          { $count: 'count' },
        ],
        as: 'listingStats',
      },
    },
    { $addFields: { listingCount: { $ifNull: [{ $arrayElemAt: ['$listingStats.count', 0] }, 0] } } },
    { $project: { listingStats: 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

categoriesRouter.get('/:id', asyncHandler(async (req, res) => {
  const item = await Categories.findOne({ _id: toObjectId(req.params.id) });
  if (!item) throw ApiError.notFound('Category not found');
  sendSuccess(res, { data: item });
}));

categoriesRouter.post('/', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const input = categorySchema.parse(req.body);
  const doc = { ...input, createdAt: new Date() };
  const { insertedId } = await Categories.insertOne(doc);
  sendSuccess(res, { message: 'Category created', data: { ...doc, _id: insertedId }, statusCode: 201 });
}));

categoriesRouter.patch('/:id', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const input = categorySchema.partial().parse(req.body);
  const result = await Categories.findOneAndUpdate(
    { _id: toObjectId(req.params.id) },
    { $set: input },
    { returnDocument: 'after' }
  );
  if (!result) throw ApiError.notFound('Category not found');
  sendSuccess(res, { message: 'Category updated', data: result });
}));

categoriesRouter.delete('/:id', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const count = await Listings.countDocuments({ categoryId: _id });
  if (count > 0) throw ApiError.conflict('Category has listings, cannot delete');
  const result = await Categories.deleteOne({ _id });
  if (!result.deletedCount) throw ApiError.notFound('Category not found');
  sendSuccess(res, { message: 'Category deleted' });
}));

/* ======================== USERS MODULE ======================== */

const updateMeSchema = z.object({
  name: z.string().min(2).optional(),
  profileImage: z.string().optional(),
  phone: z.string().optional(),
  address: z.string().optional(),
  businessName: z.string().optional(),
  businessDescription: z.string().optional(),
});

const usersRouter = express.Router();

usersRouter.get('/me', auth, asyncHandler(async (req, res) => {
  const user = await Users.findOne({ _id: toObjectId(req.user.id) });
  if (!user) throw ApiError.notFound('User not found');
  sendSuccess(res, { data: toPublicUser(user) });
}));

usersRouter.patch('/me', auth, asyncHandler(async (req, res) => {
  const input = updateMeSchema.parse(req.body);
  const result = await Users.findOneAndUpdate(
    { _id: toObjectId(req.user.id) },
    { $set: { ...input, updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  if (!result) throw ApiError.notFound('User not found');
  sendSuccess(res, { message: 'Profile updated', data: toPublicUser(result) });
}));

usersRouter.post('/me/wishlist/:listingId', auth, asyncHandler(async (req, res) => {
  const listingId = toObjectId(req.params.listingId);
  const listing = await Listings.findOne({ _id: listingId });
  if (!listing) throw ApiError.notFound('Listing not found');
  const result = await Users.findOneAndUpdate(
    { _id: toObjectId(req.user.id) },
    { $addToSet: { wishlist: listingId }, $set: { updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  sendSuccess(res, { message: 'Added to wishlist', data: toPublicUser(result) });
}));

usersRouter.delete('/me/wishlist/:listingId', auth, asyncHandler(async (req, res) => {
  const listingId = toObjectId(req.params.listingId);
  const result = await Users.findOneAndUpdate(
    { _id: toObjectId(req.user.id) },
    { $pull: { wishlist: listingId }, $set: { updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  sendSuccess(res, { message: 'Removed from wishlist', data: toPublicUser(result) });
}));

usersRouter.get('/me/wishlist', auth, asyncHandler(async (req, res) => {
  const user = await Users.findOne({ _id: toObjectId(req.user.id) }, { projection: { wishlist: 1 } });
  const ids = user?.wishlist || [];
  if (!ids.length) return sendSuccess(res, { data: [] });
  const items = await Listings.find({ _id: { $in: ids }, status: 'approved' }).toArray();
  sendSuccess(res, { data: items });
}));

// Public seller/user summary (safe fields only).
usersRouter.get('/public/:id', asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const user = await Users.findOne(
    { _id },
    { projection: { name: 1, profileImage: 1, role: 1, sellerStatus: 1, businessName: 1, businessDescription: 1, createdAt: 1 } }
  );
  if (!user) throw ApiError.notFound('User not found');

  const reviewStats = await Reviews.aggregate([
    { $match: { sellerId: _id } },
    { $group: { _id: '$sellerId', averageRating: { $avg: '$rating' }, reviewCount: { $sum: 1 } } },
  ]).toArray();

  sendSuccess(res, {
    data: {
      id: user._id,
      name: user.name,
      profileImage: user.profileImage || '',
      role: user.role,
      sellerStatus: user.sellerStatus || 'none',
      businessName: user.businessName || '',
      businessDescription: user.businessDescription || '',
      createdAt: user.createdAt,
      averageRating: Number((reviewStats[0]?.averageRating || 0).toFixed(1)),
      reviewCount: reviewStats[0]?.reviewCount || 0,
    },
  });
}));

usersRouter.get('/admin/all', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const { search, role } = req.query;
  const filter = {};
  if (role) filter.role = role;
  if (search) {
    const rx = new RegExp(search, 'i');
    filter.$or = [{ name: rx }, { email: rx }];
  }
  const items = await Users.find(filter, { projection: { passwordHash: 0 } }).sort({ createdAt: -1 }).toArray();
  sendSuccess(res, { data: items });
}));

usersRouter.patch('/admin/:id/ban', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const banned = Boolean(req.body.banned);
  const result = await Users.findOneAndUpdate(
    { _id: toObjectId(req.params.id) },
    { $set: { banned, updatedAt: new Date() } },
    { returnDocument: 'after', projection: { passwordHash: 0 } }
  );
  if (!result) throw ApiError.notFound('User not found');
  sendSuccess(res, { message: banned ? 'User banned' : 'User unbanned', data: result });
}));

usersRouter.patch('/admin/:id/promote', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const userId = toObjectId(req.params.id);
  const now = new Date();
  const result = await Users.findOneAndUpdate(
    { _id: userId },
    { $set: { role: 'seller', sellerStatus: 'approved', updatedAt: now } },
    { returnDocument: 'after', projection: { passwordHash: 0 } }
  );
  if (!result) throw ApiError.notFound('User not found');
  // Fix 3: keep seller application records consistent when admin promotes a user directly.
  await SellerApplications.updateOne(
    { userId, status: 'pending' },
    { $set: { status: 'approved', reviewedBy: toObjectId(req.user.id), reviewedAt: now } }
  );
  sendSuccess(res, { message: 'User promoted to seller', data: result });
}));

// Move a seller (registered directly, no application document) between
// pending / approved / cancelled — keeps any application docs in sync too.
usersRouter.patch('/admin/:id/seller-status', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const { status } = req.body;
  if (!['pending', 'approved', 'rejected'].includes(status)) {
    throw ApiError.badRequest('Status must be pending, approved or rejected');
  }
  const userId = toObjectId(req.params.id);
  const user = await Users.findOne({ _id: userId });
  if (!user) throw ApiError.notFound('User not found');

  const now = new Date();
  const set = { sellerStatus: status, updatedAt: now };
  if (status === 'approved') set.role = 'seller';

  const result = await Users.findOneAndUpdate(
    { _id: userId },
    { $set: set },
    { returnDocument: 'after', projection: { passwordHash: 0 } }
  );

  const appSet =
    status === 'pending'
      ? { status, reviewedBy: null, reviewedAt: null, updatedAt: now }
      : { status, reviewedBy: toObjectId(req.user.id), reviewedAt: now, updatedAt: now };
  await SellerApplications.updateMany({ userId }, { $set: appSet });

  sendSuccess(res, {
    message:
      status === 'approved'
        ? 'Seller approved'
        : status === 'rejected'
          ? 'Seller cancelled'
          : 'Seller moved back to pending',
    data: result,
  });
}));

/* ======================== SELLER APPLICATIONS MODULE ======================== */

const sellerAppSchema = z.object({
  businessName: z.string().min(2),
  businessDescription: z.string().min(5),
  nidOrDocument: z.string().min(1),
});

const sellerApplicationsRouter = express.Router();

sellerApplicationsRouter.post('/', auth, asyncHandler(async (req, res) => {
  // Fix 9: only buyers (role "user") can apply; admins/sellers must not submit applications.
  if (req.user.role !== 'user') throw ApiError.forbidden('Only buyers can apply to become a seller');
  const input = sellerAppSchema.parse(req.body);

  const pending = await SellerApplications.findOne({ userId: toObjectId(req.user.id), status: 'pending' });
  if (pending) throw ApiError.conflict('You already have a pending seller application');

  const doc = {
    userId: toObjectId(req.user.id),
    businessName: input.businessName,
    businessDescription: input.businessDescription,
    nidOrDocument: input.nidOrDocument,
    status: 'pending',
    reviewedBy: null,
    reviewedAt: null,
    createdAt: new Date(),
  };
  const { insertedId } = await SellerApplications.insertOne(doc);
  sendSuccess(res, { message: 'Seller application submitted', data: { ...doc, _id: insertedId }, statusCode: 201 });
}));

sellerApplicationsRouter.get('/me', auth, asyncHandler(async (req, res) => {
  const appDoc = await SellerApplications.findOne(
    { userId: toObjectId(req.user.id) },
    { sort: { createdAt: -1 } }
  );
  sendSuccess(res, { data: appDoc || null });
}));

sellerApplicationsRouter.get('/admin/all', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const filter = req.query.status ? { status: req.query.status } : {};
  const items = await SellerApplications.aggregate([
    { $match: filter },
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'users', localField: 'userId', foreignField: '_id', as: 'user' } },
    { $unwind: { path: '$user', preserveNullAndEmptyArrays: true } },
    { $project: { 'user.passwordHash': 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

// Admin board: three lists (pending / approved / cancelled) merged from
// sellerApplications AND users who registered directly as sellers
// (they have sellerStatus but no application document).
sellerApplicationsRouter.get('/admin/board', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const [apps, directUsers] = await Promise.all([
    SellerApplications.aggregate([
      { $sort: { createdAt: -1 } },
      { $lookup: { from: 'users', localField: 'userId', foreignField: '_id', as: 'user' } },
      { $unwind: { path: '$user', preserveNullAndEmptyArrays: true } },
      { $project: { 'user.passwordHash': 0 } },
    ]).toArray(),
    Users.find(
      { sellerStatus: { $in: ['pending', 'approved', 'rejected'] } },
      { projection: { name: 1, email: 1, profileImage: 1, role: 1, sellerStatus: 1, businessName: 1, businessDescription: 1, createdAt: 1 } }
    ).sort({ createdAt: -1 }).toArray(),
  ]);

  const appUserIds = new Set(apps.map((a) => String(a.userId)));
  const board = { pending: [], approved: [], rejected: [] };
  const normalize = (s) => (['pending', 'approved', 'rejected'].includes(s) ? s : 'pending');

  for (const a of apps) {
    const status = normalize(a.status);
    board[status].push({
      kind: 'application',
      id: String(a._id),
      status,
      businessName: a.businessName || '',
      businessDescription: a.businessDescription || '',
      createdAt: a.createdAt ?? null,
      user: a.user
        ? { name: a.user.name || 'User', email: a.user.email || '', profileImage: a.user.profileImage || '' }
        : { name: 'User', email: '', profileImage: '' },
    });
  }

  for (const u of directUsers) {
    if (appUserIds.has(String(u._id))) continue; // already represented by its application
    board[normalize(u.sellerStatus)].push({
      kind: 'user',
      id: String(u._id),
      status: normalize(u.sellerStatus),
      businessName: u.businessName || '',
      businessDescription: u.businessDescription || '',
      createdAt: u.createdAt ?? null,
      user: { name: u.name || 'User', email: u.email || '', profileImage: u.profileImage || '' },
    });
  }

  sendSuccess(res, { data: board });
}));

sellerApplicationsRouter.patch('/admin/:id/review', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  // Supports free movement between pending <-> approved <-> rejected (cancelled):
  // pending:    approve / cancel
  // approved:   move back to pending / cancel
  // cancelled:  move back to pending / approve
  const { status } = req.body;
  if (!['pending', 'approved', 'rejected'].includes(status)) {
    throw ApiError.badRequest('Status must be pending, approved or rejected');
  }

  const _id = toObjectId(req.params.id);
  const application = await SellerApplications.findOne({ _id });
  if (!application) throw ApiError.notFound('Application not found');
  if (application.status === status) throw ApiError.conflict(`Application is already ${status}`);

  const now = new Date();

  if (status === 'approved') {
    await Users.updateOne(
      { _id: application.userId },
      { $set: { role: 'seller', sellerStatus: 'approved', updatedAt: now } }
    );
  } else if (status === 'rejected') {
    // Fix 3: mark sellerStatus as "rejected" (not "none") so the UI can distinguish rejection from never-applied.
    // Also demotes an approved seller so requireApprovedSeller blocks seller-only APIs.
    await Users.updateOne(
      { _id: application.userId },
      { $set: { sellerStatus: 'rejected', updatedAt: now } }
    );
  } else {
    // Back to pending: clear the previous review and put the user's seller status back to pending.
    await Users.updateOne(
      { _id: application.userId },
      { $set: { sellerStatus: 'pending', updatedAt: now } }
    );
  }

  const set = { status, updatedAt: now };
  if (status === 'pending') {
    set.reviewedBy = null;
    set.reviewedAt = null;
  } else {
    set.reviewedBy = toObjectId(req.user.id);
    set.reviewedAt = now;
  }

  const result = await SellerApplications.findOneAndUpdate(
    { _id },
    { $set: set },
    { returnDocument: 'after' }
  );
  sendSuccess(res, {
    message: status === 'pending' ? 'Application moved back to pending' : `Application ${status}`,
    data: result,
  });
}));

/* ======================== LISTINGS MODULE ======================== */

const listingInputSchema = z.object({
  title: z.string().min(3),
  description: z.string().min(10),
  price: z.number().positive(),
  categoryId: z.string(),
  condition: z.enum(['New', 'Like New', 'Used', 'Refurbished']),
  location: z.string().min(2),
  images: z.array(z.string()).default([]),
});

const SORT_MAP = {
  newest: { createdAt: -1 },
  price_asc: { price: 1 },
  price_desc: { price: -1 },
  popular: { views: -1 },
};

const listingsRouter = express.Router();

// Public: GET /listings — search/filter/sort/pagination over approved listings only.
listingsRouter.get('/', asyncHandler(async (req, res) => {
  const query = req.query;
  const page = Math.max(1, parseInt(query.page) || 1);
  const limit = Math.min(50, parseInt(query.limit) || 12);

  const filter = { status: 'approved' };
  if (query.q) filter.$text = { $search: query.q };
  if (query.categoryId) filter.categoryId = toObjectId(query.categoryId);
  if (query.condition) filter.condition = query.condition;
  if (query.location) filter.location = new RegExp(query.location, 'i');
  if (query.minPrice || query.maxPrice) {
    filter.price = {};
    if (query.minPrice) filter.price.$gte = Number(query.minPrice);
    if (query.maxPrice) filter.price.$lte = Number(query.maxPrice);
  }
  const sort = SORT_MAP[query.sort] ?? SORT_MAP.newest;

  const [items, total] = await Promise.all([
    Listings.aggregate([
      { $match: filter },
      { $sort: sort },
      { $skip: (page - 1) * limit },
      { $limit: limit },
      { $lookup: { from: 'categories', localField: 'categoryId', foreignField: '_id', as: 'category' } },
      { $unwind: { path: '$category', preserveNullAndEmptyArrays: true } },
    ]).toArray(),
    Listings.countDocuments(filter),
  ]);

  sendSuccess(res, { data: { items, page, limit, total, totalPages: Math.max(1, Math.ceil(total / limit)) } });
}));

// Static routes MUST come before /:id, otherwise they are swallowed by /:id.
listingsRouter.get('/featured', asyncHandler(async (req, res) => {
  const limit = Math.min(20, parseInt(req.query.limit) || 8);
  const items = await Listings.aggregate([
    { $match: { status: 'approved', featured: true } },
    { $sort: { createdAt: -1 } },
    { $limit: limit },
    { $lookup: { from: 'categories', localField: 'categoryId', foreignField: '_id', as: 'category' } },
    { $unwind: { path: '$category', preserveNullAndEmptyArrays: true } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

listingsRouter.get('/seller/me', auth, requireApprovedSeller, asyncHandler(async (req, res) => {
  const items = await Listings.find({ sellerId: toObjectId(req.user.id) }).sort({ createdAt: -1 }).toArray();
  sendSuccess(res, { data: items });
}));

listingsRouter.get('/admin/all', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const filter = req.query.status ? { status: req.query.status } : {};
  const items = await Listings.aggregate([
    { $match: filter },
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'users', localField: 'sellerId', foreignField: '_id', as: 'seller' } },
    { $unwind: { path: '$seller', preserveNullAndEmptyArrays: true } },
    { $project: { 'seller.passwordHash': 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

listingsRouter.get('/:id/similar', asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const limit = Math.min(12, parseInt(req.query.limit) || 4);
  const listing = await Listings.findOne({ _id }, { projection: { categoryId: 1 } });
  if (!listing) throw ApiError.notFound('Listing not found');

  const items = await Listings.aggregate([
    { $match: { _id: { $ne: _id }, status: 'approved', categoryId: listing.categoryId } },
    { $sort: { createdAt: -1 } },
    { $limit: limit },
    { $lookup: { from: 'categories', localField: 'categoryId', foreignField: '_id', as: 'category' } },
    { $unwind: { path: '$category', preserveNullAndEmptyArrays: true } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

listingsRouter.get('/:id', optionalAuth, asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  // Fix 2: only approved listings are publicly visible and get view increments.
  const approved = await Listings.findOneAndUpdate(
    { _id, status: 'approved' },
    { $inc: { views: 1 } },
    { returnDocument: 'after' }
  );
  if (approved) return sendSuccess(res, { data: approved });

  // Fix 2: allow owner or admin (when a valid token is present) to view any status; others get 404.
  if (req.user) {
    const listing = await Listings.findOne({ _id });
    if (listing) {
      const isOwner = listing.sellerId?.toString() === req.user.id;
      const isAdmin = req.user.role === 'admin';
      if (isOwner || isAdmin) return sendSuccess(res, { data: listing });
    }
  }
  throw ApiError.notFound('Listing not found');
}));

listingsRouter.post('/', auth, requireApprovedSeller, asyncHandler(async (req, res) => {
  const input = listingInputSchema.parse(req.body);
  const now = new Date();
  const doc = {
    ...input,
    categoryId: toObjectId(input.categoryId),
    sellerId: toObjectId(req.user.id),
    status: 'pending',
    featured: false,
    views: 0,
    createdAt: now,
    updatedAt: now,
  };
  const { insertedId } = await Listings.insertOne(doc);
  sendSuccess(res, { message: 'Listing submitted for review', data: { ...doc, _id: insertedId }, statusCode: 201 });
}));

listingsRouter.patch('/:id', auth, requireApprovedSeller, asyncHandler(async (req, res) => {
  const input = listingInputSchema.partial().parse(req.body);
  const _id = toObjectId(req.params.id);
  const listing = await Listings.findOne({ _id });
  if (!listing) throw ApiError.notFound('Listing not found');
  // Security: ownership check from req.user, never from body.
  if (listing.sellerId.toString() !== req.user.id) throw ApiError.forbidden('You do not own this listing');
  // Fix 8: sold listings are immutable (historical record tied to orders/reviews).
  if (listing.status === 'sold') throw ApiError.badRequest('Sold listing cannot be edited');

  const update = { ...input, status: 'pending', updatedAt: new Date() };
  if (update.categoryId) update.categoryId = toObjectId(update.categoryId);
  const result = await Listings.findOneAndUpdate({ _id }, { $set: update }, { returnDocument: 'after' });
  sendSuccess(res, { message: 'Listing updated and resubmitted for review', data: result });
}));

listingsRouter.delete('/:id', auth, requireApprovedSeller, asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const listing = await Listings.findOne({ _id });
  if (!listing) throw ApiError.notFound('Listing not found');
  if (listing.sellerId.toString() !== req.user.id) throw ApiError.forbidden('You do not own this listing');

  // Fix 4: preserve order history. Soft-remove listings that have orders; hard delete only when unused.
  const orderCount = await Orders.countDocuments({ listingId: _id });
  if (orderCount > 0) {
    await Listings.updateOne({ _id }, { $set: { status: 'removed', updatedAt: new Date() } });
    return sendSuccess(res, { message: 'Listing archived (has orders)' });
  }

  await Listings.deleteOne({ _id });
  sendSuccess(res, { message: 'Listing deleted' });
}));

listingsRouter.patch('/:id/status', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  if (!['approved', 'rejected'].includes(req.body.status)) throw ApiError.badRequest('Status must be approved or rejected');
  const result = await Listings.findOneAndUpdate(
    { _id: toObjectId(req.params.id) },
    { $set: { status: req.body.status, updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  if (!result) throw ApiError.notFound('Listing not found');
  sendSuccess(res, { message: `Listing ${req.body.status}`, data: result });
}));

listingsRouter.patch('/:id/feature', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const result = await Listings.findOneAndUpdate(
    { _id: toObjectId(req.params.id) },
    { $set: { featured: Boolean(req.body.featured), updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  if (!result) throw ApiError.notFound('Listing not found');
  sendSuccess(res, { message: 'Listing feature flag updated', data: result });
}));

/* ======================== ORDERS MODULE ======================== */

const orderCreateSchema = z.object({
  listingId: z.string(),
  shippingAddress: z.string().min(5),
});

const ordersRouter = express.Router();

ordersRouter.post('/', auth, asyncHandler(async (req, res) => {
  const input = orderCreateSchema.parse(req.body);
  const listingId = toObjectId(input.listingId);

  const listing = await Listings.findOne({ _id: listingId });
  if (!listing) throw ApiError.notFound('Listing not found');
  if (listing.status !== 'approved') throw ApiError.badRequest('Listing is not available for purchase');
  if (listing.sellerId.toString() === req.user.id) throw ApiError.badRequest('You cannot buy your own listing');

  // Fix 10: prevent duplicate unpaid/pending orders for the same buyer+listing.
  const existingUnpaid = await Orders.findOne({
    buyerId: toObjectId(req.user.id),
    listingId,
    status: 'pending',
    paymentStatus: 'unpaid',
  });
  if (existingUnpaid) throw ApiError.conflict('You already have an unpaid order for this listing');

  const now = new Date();
  const doc = {
    buyerId: toObjectId(req.user.id),
    sellerId: listing.sellerId,
    listingId,
    // Security: amount is always sourced from DB, never from the request body.
    amount: listing.price,
    status: 'pending',
    paymentStatus: 'unpaid',
    shippingAddress: input.shippingAddress,
    createdAt: now,
    updatedAt: now,
  };
  const { insertedId } = await Orders.insertOne(doc);
  sendSuccess(res, { message: 'Order created', data: { ...doc, _id: insertedId }, statusCode: 201 });
}));

ordersRouter.get('/me', auth, asyncHandler(async (req, res) => {
  const items = await Orders.aggregate([
    { $match: { buyerId: toObjectId(req.user.id) } },
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'listings', localField: 'listingId', foreignField: '_id', as: 'listing' } },
    { $unwind: { path: '$listing', preserveNullAndEmptyArrays: true } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

ordersRouter.get('/seller/me', auth, requireApprovedSeller, asyncHandler(async (req, res) => {
  const items = await Orders.aggregate([
    { $match: { sellerId: toObjectId(req.user.id) } },
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'listings', localField: 'listingId', foreignField: '_id', as: 'listing' } },
    { $unwind: { path: '$listing', preserveNullAndEmptyArrays: true } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

ordersRouter.get('/admin/all', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const { status, paymentStatus, search } = req.query;
  const filter = {};
  if (status) filter.status = status;
  if (paymentStatus) filter.paymentStatus = paymentStatus;
  if (search) {
    // Fix 12: admin order search also matches buyer/seller name/email.
    const rx = new RegExp(String(search), 'i');
    const matchedUsers = await Users.find(
      { $or: [{ name: rx }, { email: rx }] },
      { projection: { _id: 1 } }
    ).toArray();
    const userIds = matchedUsers.map(u => u._id);
    filter.$or = [
      ...(ObjectId.isValid(search) ? [{ _id: new ObjectId(search) }] : []),
      { shippingAddress: rx },
      { buyerId: { $in: userIds } },
      { sellerId: { $in: userIds } },
    ];
  }
  const items = await Orders.aggregate([
    { $match: filter },
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'users', localField: 'buyerId', foreignField: '_id', as: 'buyer' } },
    { $unwind: { path: '$buyer', preserveNullAndEmptyArrays: true } },
    { $lookup: { from: 'users', localField: 'sellerId', foreignField: '_id', as: 'seller' } },
    { $unwind: { path: '$seller', preserveNullAndEmptyArrays: true } },
    { $project: { 'buyer.passwordHash': 0, 'seller.passwordHash': 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

ordersRouter.get('/:id', auth, asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const order = await Orders.findOne({ _id });
  if (!order) throw ApiError.notFound('Order not found');

  // Security: only buyer, seller, or admin can view.
  const isBuyer = order.buyerId.toString() === req.user.id;
  const isSeller = order.sellerId.toString() === req.user.id;
  const isAdmin = req.user.role === 'admin';
  if (!isBuyer && !isSeller && !isAdmin) throw ApiError.forbidden('Not allowed to view this order');

  const populated = await Orders.aggregate([
    { $match: { _id } },
    { $lookup: { from: 'listings', localField: 'listingId', foreignField: '_id', as: 'listing' } },
    { $unwind: { path: '$listing', preserveNullAndEmptyArrays: true } },
    { $lookup: { from: 'users', localField: 'buyerId', foreignField: '_id', as: 'buyer' } },
    { $unwind: { path: '$buyer', preserveNullAndEmptyArrays: true } },
    { $lookup: { from: 'users', localField: 'sellerId', foreignField: '_id', as: 'seller' } },
    { $unwind: { path: '$seller', preserveNullAndEmptyArrays: true } },
    { $project: { 'buyer.passwordHash': 0, 'seller.passwordHash': 0 } },
  ]).toArray();

  sendSuccess(res, { data: populated[0] });
}));

ordersRouter.patch('/:id/ship', auth, requireApprovedSeller, asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const order = await Orders.findOne({ _id });
  if (!order) throw ApiError.notFound('Order not found');
  if (order.sellerId.toString() !== req.user.id) throw ApiError.forbidden('Not your order');
  if (order.status !== 'confirmed' || order.paymentStatus !== 'paid') {
    throw ApiError.badRequest('Order must be confirmed and paid before shipping');
  }
  const result = await Orders.findOneAndUpdate(
    { _id },
    { $set: { status: 'shipped', updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  sendSuccess(res, { message: 'Order marked as shipped', data: result });
}));

ordersRouter.patch('/:id/deliver', auth, asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const order = await Orders.findOne({ _id });
  if (!order) throw ApiError.notFound('Order not found');
  if (order.buyerId.toString() !== req.user.id) throw ApiError.forbidden('Only the buyer can mark delivered');
  if (order.status !== 'shipped') throw ApiError.badRequest('Order must be shipped first');
  const result = await Orders.findOneAndUpdate(
    { _id },
    { $set: { status: 'delivered', updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  sendSuccess(res, { message: 'Order marked as delivered', data: result });
}));

ordersRouter.patch('/:id/cancel', auth, asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const order = await Orders.findOne({ _id });
  if (!order) throw ApiError.notFound('Order not found');
  const isBuyer = order.buyerId.toString() === req.user.id;
  const isAdmin = req.user.role === 'admin';
  if (!isBuyer && !isAdmin) throw ApiError.forbidden('Not allowed to cancel');
  if (!['pending', 'confirmed'].includes(order.status)) throw ApiError.badRequest('Order cannot be cancelled at this stage');
  if (order.paymentStatus === 'paid') throw ApiError.badRequest('Paid order cannot be cancelled; request a refund');
  const result = await Orders.findOneAndUpdate(
    { _id },
    { $set: { status: 'cancelled', updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  sendSuccess(res, { message: 'Order cancelled', data: result });
}));

ordersRouter.patch('/admin/:id/refund', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const order = await Orders.findOne({ _id });
  if (!order) throw ApiError.notFound('Order not found');
  if (order.paymentStatus !== 'paid') throw ApiError.badRequest('Only paid orders can be refunded');
  const result = await Orders.findOneAndUpdate(
    { _id },
    { $set: { status: 'refunded', paymentStatus: 'refunded', updatedAt: new Date() } },
    { returnDocument: 'after' }
  );
  sendSuccess(res, { message: 'Order refunded', data: result });
}));

/* ======================== PAYMENTS MODULE ======================== */

// Mock gateway helper. Replace with real Stripe SDK calls when STRIPE_SECRET_KEY is set.
function isStripeConfigured() {
  return Boolean(STRIPE_SECRET_KEY);
}

async function createCheckoutSession({ order, successUrl, cancelUrl }) {
  if (isStripeConfigured()) {
    // Real Stripe integration: uncomment and use the Stripe SDK.
    // const Stripe = (await import('stripe')).default;
    // const stripe = new Stripe(STRIPE_SECRET_KEY);
    // const session = await stripe.checkout.sessions.create({
    //   mode: 'payment',
    //   line_items: [{ price_data: { currency: 'bdt', product_data: { name: `Order ${order._id}` }, unit_amount: Math.round(order.amount * 100) }, quantity: 1 }],
    //   success_url: successUrl,
    //   cancel_url: cancelUrl,
    //   metadata: { orderId: order._id.toString() },
    // });
    // return { checkoutUrl: session.url, sessionId: session.id };
    throw ApiError.badGateway('Stripe SDK not wired in this build');
  }

  // MOCK gateway: returns a local callback URL so the flow can be tested end-to-end.
  // Fix 1: for the mock flow, the frontend mock-payment page should read `secret` from the
  // query and send it as the `x-callback-secret` header when POSTing to /api/v1/payments/callback.
  // Real Stripe webhooks must NOT use this shared secret; verify with stripe.webhooks.constructEvent.
  const sessionId = 'mock_sess_' + crypto.randomBytes(8).toString('hex');
  const checkoutUrl = `${CLIENT_ORIGIN}/payment/mock?sessionId=${sessionId}&orderId=${order._id}&secret=${encodeURIComponent(PAYMENT_CALLBACK_SECRET)}`;
  return { checkoutUrl, sessionId };
}

const paymentsRouter = express.Router();

paymentsRouter.post('/create-checkout', auth, paymentLimiter, asyncHandler(async (req, res) => {
  // Fix 13: validate request body.
  const { orderId } = z.object({ orderId: z.string().min(1) }).parse(req.body);
  const _id = toObjectId(orderId);
  const order = await Orders.findOne({ _id });
  if (!order) throw ApiError.notFound('Order not found');
  if (order.buyerId.toString() !== req.user.id) throw ApiError.forbidden('Not your order');
  if (!['pending', 'confirmed'].includes(order.status)) throw ApiError.badRequest('Order is not payable');
  if (order.paymentStatus !== 'unpaid') throw ApiError.conflict('Order is already paid or refunded');

  // Idempotency: reject if a paid payment already exists for this order.
  const existingPaid = await Payments.findOne({ orderId: _id, status: 'paid' });
  if (existingPaid) throw ApiError.conflict('Payment already completed for this order');

  const successUrl = `${CLIENT_ORIGIN}/payment/success?orderId=${order._id}`;
  const cancelUrl = `${CLIENT_ORIGIN}/payment/cancel?orderId=${order._id}`;
  const session = await createCheckoutSession({ order, successUrl, cancelUrl });

  sendSuccess(res, { message: 'Checkout session created', data: { ...session, orderId: order._id, amount: order.amount } });
}));

// Public callback/webhook. Must verify authenticity before trusting the payload.
paymentsRouter.post('/callback', asyncHandler(async (req, res) => {
  // Fix 1: verify shared callback secret to prevent forged "paid" callbacks.
  // Real Stripe: verify signature with STRIPE_WEBHOOK_SECRET using stripe.webhooks.constructEvent
  // and do NOT rely on this shared-secret header for Stripe events.
  //   const sig = req.headers['stripe-signature'];
  //   const event = stripe.webhooks.constructEvent(req.rawBody, sig, STRIPE_WEBHOOK_SECRET);
  const callbackSecret = req.header('x-callback-secret');
  if (!PAYMENT_CALLBACK_SECRET || callbackSecret !== PAYMENT_CALLBACK_SECRET) {
    throw ApiError.unauthorized('Invalid callback signature');
  }

  const { orderId, transactionId, status, gatewayResponse } = req.body;
  if (!orderId) throw ApiError.badRequest('orderId is required');
  const _id = toObjectId(orderId);
  const order = await Orders.findOne({ _id });
  if (!order) throw ApiError.notFound('Order not found');

  // Idempotency: if already paid, return success without double-writing.
  const existingPaid = await Payments.findOne({ orderId: _id, status: 'paid' });
  if (existingPaid) return sendSuccess(res, { message: 'Payment already processed', data: existingPaid });

  if (status !== 'paid') {
    await Orders.updateOne({ _id }, { $set: { paymentStatus: 'failed', updatedAt: new Date() } });
    return sendSuccess(res, { message: 'Payment failed', data: { orderId: _id, status: 'failed' } });
  }

  const txnId = transactionId || 'TXN_' + crypto.randomBytes(10).toString('hex');
  const now = new Date();
  const paymentDoc = {
    orderId: _id,
    transactionId: txnId,
    amount: order.amount, // Security: amount from DB, never from callback body.
    method: gatewayResponse?.method || 'mock',
    status: 'paid',
    gatewayResponse: gatewayResponse || {},
    createdAt: now,
  };
  try {
    await Payments.insertOne(paymentDoc);
  } catch (e) {
    // Unique index race: treat as idempotent success.
    if (e.code === 11000) return sendSuccess(res, { message: 'Payment already processed' });
    throw e;
  }

  await Orders.updateOne(
    { _id },
    { $set: { paymentStatus: 'paid', status: 'confirmed', updatedAt: now } }
  );
  // Mark listing sold only if not already sold.
  await Listings.updateOne(
    { _id: order.listingId, status: { $ne: 'sold' } },
    { $set: { status: 'sold', updatedAt: now } }
  );

  sendSuccess(res, { message: 'Payment confirmed', data: paymentDoc });
}));

paymentsRouter.get('/me', auth, asyncHandler(async (req, res) => {
  const items = await Payments.aggregate([
    { $lookup: { from: 'orders', localField: 'orderId', foreignField: '_id', as: 'order' } },
    { $unwind: { path: '$order', preserveNullAndEmptyArrays: true } },
    { $match: { 'order.buyerId': toObjectId(req.user.id) } },
    { $sort: { createdAt: -1 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

paymentsRouter.get('/admin/all', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const items = await Payments.aggregate([
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'orders', localField: 'orderId', foreignField: '_id', as: 'order' } },
    { $unwind: { path: '$order', preserveNullAndEmptyArrays: true } },
    { $lookup: { from: 'users', localField: 'order.buyerId', foreignField: '_id', as: 'buyer' } },
    { $unwind: { path: '$buyer', preserveNullAndEmptyArrays: true } },
    { $lookup: { from: 'users', localField: 'order.sellerId', foreignField: '_id', as: 'seller' } },
    { $unwind: { path: '$seller', preserveNullAndEmptyArrays: true } },
    { $project: { 'buyer.passwordHash': 0, 'seller.passwordHash': 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

paymentsRouter.patch('/admin/:id/refund', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const _id = toObjectId(req.params.id);
  const payment = await Payments.findOne({ _id });
  if (!payment) throw ApiError.notFound('Payment not found');
  if (payment.status !== 'paid') throw ApiError.badRequest('Only paid payments can be refunded');

  const now = new Date();
  await Payments.updateOne({ _id }, { $set: { status: 'refunded', updatedAt: now } });
  await Orders.updateOne(
    { _id: payment.orderId },
    { $set: { paymentStatus: 'refunded', status: 'refunded', updatedAt: now } }
  );
  sendSuccess(res, { message: 'Payment refunded' });
}));

/* ======================== REVIEWS MODULE ======================== */

const reviewSchema = z.object({
  orderId: z.string(),
  rating: z.number().int().min(1).max(5),
  comment: z.string().min(2).max(1000),
});

const reviewsRouter = express.Router();

reviewsRouter.get('/me', auth, asyncHandler(async (req, res) => {
  const items = await Reviews.aggregate([
    { $match: { reviewerId: toObjectId(req.user.id) } },
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'listings', localField: 'listingId', foreignField: '_id', as: 'listing' } },
    { $unwind: { path: '$listing', preserveNullAndEmptyArrays: true } },
    { $lookup: { from: 'users', localField: 'sellerId', foreignField: '_id', as: 'seller' } },
    { $unwind: { path: '$seller', preserveNullAndEmptyArrays: true } },
    { $project: { 'seller.passwordHash': 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

reviewsRouter.get('/seller/:sellerId/summary', asyncHandler(async (req, res) => {
  const sellerId = toObjectId(req.params.sellerId);
  const stats = await Reviews.aggregate([
    { $match: { sellerId } },
    {
      $group: {
        _id: '$sellerId',
        averageRating: { $avg: '$rating' },
        reviewCount: { $sum: 1 },
        ratings: { $push: '$rating' },
      },
    },
  ]).toArray();
  const row = stats[0];
  const distribution = { 1: 0, 2: 0, 3: 0, 4: 0, 5: 0 };
  for (const r of row?.ratings || []) {
    if (distribution[r] !== undefined) distribution[r] += 1;
  }
  sendSuccess(res, {
    data: {
      averageRating: Number((row?.averageRating || 0).toFixed(1)),
      reviewCount: row?.reviewCount || 0,
      distribution,
    },
  });
}));

reviewsRouter.post('/', auth, asyncHandler(async (req, res) => {
  const input = reviewSchema.parse(req.body);
  const orderId = toObjectId(input.orderId);
  const order = await Orders.findOne({ _id: orderId });
  if (!order) throw ApiError.notFound('Order not found');
  if (order.buyerId.toString() !== req.user.id) throw ApiError.forbidden('Only the buyer can review');
  if (order.status !== 'delivered') throw ApiError.badRequest('You can only review delivered orders');

  // Unique index on orderId also guards against duplicates at DB level.
  const existing = await Reviews.findOne({ orderId });
  if (existing) throw ApiError.conflict('Review already submitted');

  const doc = {
    orderId,
    reviewerId: toObjectId(req.user.id),
    sellerId: order.sellerId,
    listingId: order.listingId,
    rating: input.rating,
    comment: input.comment,
    createdAt: new Date(),
  };
  try {
    const { insertedId } = await Reviews.insertOne(doc);
    sendSuccess(res, { message: 'Review submitted', data: { ...doc, _id: insertedId }, statusCode: 201 });
  } catch (e) {
    if (e.code === 11000) throw ApiError.conflict('Review already submitted');
    throw e;
  }
}));

reviewsRouter.get('/seller/:sellerId', asyncHandler(async (req, res) => {
  const sellerId = toObjectId(req.params.sellerId);
  const items = await Reviews.aggregate([
    { $match: { sellerId } },
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'users', localField: 'reviewerId', foreignField: '_id', as: 'reviewer' } },
    { $unwind: { path: '$reviewer', preserveNullAndEmptyArrays: true } },
    { $project: { 'reviewer.passwordHash': 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

reviewsRouter.get('/admin/all', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const items = await Reviews.aggregate([
    { $sort: { createdAt: -1 } },
    { $lookup: { from: 'users', localField: 'reviewerId', foreignField: '_id', as: 'reviewer' } },
    { $unwind: { path: '$reviewer', preserveNullAndEmptyArrays: true } },
    { $project: { 'reviewer.passwordHash': 0 } },
  ]).toArray();
  sendSuccess(res, { data: items });
}));

reviewsRouter.delete('/admin/:id', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const result = await Reviews.deleteOne({ _id: toObjectId(req.params.id) });
  if (!result.deletedCount) throw ApiError.notFound('Review not found');
  sendSuccess(res, { message: 'Review removed' });
}));

/* ======================== AI ASSISTANT MODULE ======================== */

const aiChatSchema = z.object({
  message: z.string().min(1).max(2000),
  history: z.array(z.object({ role: z.enum(['user', 'assistant']), content: z.string() })).optional().default([]),
});

function extractPriceCeiling(text) {
  const m = text.match(/(?:under|below|less than|<=?)\s*([0-9,]+)/i);
  if (!m) return null;
  return Number(m[1].replace(/,/g, ''));
}

async function findCandidateListings(message) {
  const filter = { status: 'approved' };
  const ceiling = extractPriceCeiling(message);
  if (ceiling) filter.price = { $lte: ceiling };

  // Keyword scan for locations.
  const locations = ['Dhaka', 'Chattogram', 'Khulna', 'Rajshahi', 'Sylhet', 'Barishal', 'Rangpur', 'Mymensingh'];
  const loc = locations.find(l => new RegExp(l, 'i').test(message));
  if (loc) filter.location = new RegExp(loc, 'i');

  // Fix 6: match category keywords from the message to an active category.
  const cats = await Categories.find({ isActive: true }).toArray();
  const matchedCategory = cats.find(c => new RegExp(c.name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i').test(message));
  if (matchedCategory) filter.categoryId = matchedCategory._id;

  // Fix 6: simple keyword search on title/description via $text when message has 2+ meaningful words.
  const stopwords = new Set(['i', 'want', 'to', 'buy', 'a', 'an', 'the', 'for', 'me', 'is', 'are', 'do', 'you', 'have', 'need', 'looking', 'find', 'show', 'please', 'with', 'of', 'in', 'on', 'and', 'or', 'under', 'below', 'less', 'than', 'tk', 'bdt', 'taka', 'price', 'something', 'any', 'good']);
  const words = String(message).toLowerCase().match(/[a-z0-9]+/g) || [];
  const keywords = words.filter(w => w.length > 2 && !stopwords.has(w));

  let items = [];
  if (keywords.length >= 2) {
    try {
      // $text search uses the existing title+description text index.
      items = await Listings.find({ ...filter, $text: { $search: keywords.join(' ') } }).sort({ createdAt: -1 }).limit(10).toArray();
    } catch {
      // If $text query fails for any reason, fall back gracefully.
      items = [];
    }
  }
  if (!items.length) {
    items = await Listings.find(filter).sort({ createdAt: -1 }).limit(10).toArray();
  }
  if (!items.length) {
    // Fallback: most recent approved listings.
    items = await Listings.find({ status: 'approved' }).sort({ createdAt: -1 }).limit(10).toArray();
  }

  const catMap = new Map(cats.map(c => [c._id.toString(), c.name]));
  return items.map(l => ({
    id: l._id.toString(),
    title: l.title,
    price: l.price,
    condition: l.condition,
    location: l.location,
    category: catMap.get(l.categoryId?.toString()) || 'Unknown',
  }));
}

const aiRouter = express.Router();

aiRouter.post('/chat', auth, aiLimiter, asyncHandler(async (req, res) => {
  const input = aiChatSchema.parse(req.body);
  if (!GEMINI_API_KEY) throw ApiError.badGateway('AI service unavailable');

  const candidates = await findCandidateListings(input.message);
  const categories = await Categories.find({ isActive: true }, { projection: { name: 1 } }).toArray();

  const systemPrompt = `You are "Bechedaw Assistant", a helpful shopping assistant for Bechedaw.com, a Bangladeshi community marketplace for pre-owned goods.

RULES:
- Recommend ONLY listings from the CANDIDATE_LISTINGS JSON below. Never invent listings, prices, or availability.
- If no candidate matches, say so honestly and suggest browsing categories.
- Answer FAQs about buying, selling, payments, and reviews briefly.
- Keep answers concise (max 5 sentences) and friendly.

CANDIDATE_LISTINGS:
${JSON.stringify(candidates)}

CATEGORIES:
${JSON.stringify(categories.map(c => c.name))}

FAQ:
- Buying: browse approved listings, click Buy Now, complete payment, seller ships, buyer marks delivered.
- Selling: register as seller, wait for admin approval, create listings, listings go through moderation.
- Payments: Stripe/SSLCommerz; order is confirmed only after server-side payment verification.
- Reviews: only buyers of delivered orders can leave one review per order.`;

  // Fix 7: send the system prompt as systemInstruction (not as a user message) and keep contents as history + new message.
  const contents = [
    ...input.history.map(h => ({ role: h.role === 'assistant' ? 'model' : 'user', parts: [{ text: h.content }] })),
    { role: 'user', parts: [{ text: input.message }] },
  ];

  let geminiResp;
  try {
    const r = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${GEMINI_MODEL}:generateContent?key=${GEMINI_API_KEY}`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: systemPrompt }] },
          contents,
        }),
      }
    );
    if (!r.ok) throw new Error(`Gemini HTTP ${r.status}`);
    geminiResp = await r.json();
  } catch (e) {
    console.error('[ai]', e);
    throw ApiError.badGateway('AI service unavailable');
  }

  const reply = geminiResp?.candidates?.[0]?.content?.parts?.map(p => p.text).join('') || 'Sorry, I could not generate a response.';
  const recommendedListingIds = candidates
    .filter(c => reply.includes(c.title) || reply.toLowerCase().includes(c.title.toLowerCase()))
    .map(c => c.id);

  sendSuccess(res, { data: { reply, recommendedListingIds } });
}));

/* ======================== ANALYTICS MODULE ======================== */

function monthlyTrend(match, dateField = 'createdAt', amountField = null) {
  return [
    { $match: match },
    {
      $group: {
        _id: { y: { $year: `$${dateField}` }, m: { $month: `$${dateField}` } },
        count: { $sum: 1 },
        ...(amountField ? { revenue: { $sum: `$${amountField}` } } : {}),
      },
    },
    { $sort: { '_id.y': 1, '_id.m': 1 } },
  ];
}

const analyticsRouter = express.Router();

// Public homepage/about stats (no auth).
analyticsRouter.get('/public', asyncHandler(async (req, res) => {
  const [listings, sellers, members, categories] = await Promise.all([
    Listings.countDocuments({ status: 'approved' }),
    Users.countDocuments({ role: 'seller', sellerStatus: 'approved' }),
    Users.countDocuments({ banned: false }),
    Categories.countDocuments({ isActive: true }),
  ]);
  sendSuccess(res, { data: { listings, sellers, members, categories } });
}));

analyticsRouter.get('/seller/me', auth, requireApprovedSeller, asyncHandler(async (req, res) => {
  const sid = toObjectId(req.user.id);
  const [listingsByStatus, orderStats, monthly] = await Promise.all([
    Listings.aggregate([{ $match: { sellerId: sid } }, { $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
    Orders.aggregate([
      { $match: { sellerId: sid } },
      {
        $group: {
          _id: null,
          totalOrders: { $sum: 1 },
          revenue: { $sum: { $cond: [{ $eq: ['$paymentStatus', 'paid'] }, '$amount', 0] } },
          pendingShipments: { $sum: { $cond: [{ $eq: ['$status', 'confirmed'] }, 1, 0] } },
        },
      },
    ]).toArray(),
    Orders.aggregate(monthlyTrend({ sellerId: sid }, 'createdAt', 'amount')).toArray(),
  ]);
  sendSuccess(res, { data: { listingsByStatus, totals: orderStats[0] ?? { totalOrders: 0, revenue: 0, pendingShipments: 0 }, monthlyTrend: monthly } });
}));

analyticsRouter.get('/user/me', auth, asyncHandler(async (req, res) => {
  const uid = toObjectId(req.user.id);
  const [orderStats, user] = await Promise.all([
    Orders.aggregate([{ $match: { buyerId: uid } }, { $group: { _id: null, totalOrders: { $sum: 1 }, totalSpent: { $sum: '$amount' } } }]).toArray(),
    Users.findOne({ _id: uid }, { projection: { wishlist: 1 } }),
  ]);
  sendSuccess(res, { data: { ...(orderStats[0] ?? { totalOrders: 0, totalSpent: 0 }), wishlistCount: user?.wishlist?.length ?? 0 } });
}));

analyticsRouter.get('/admin/overview', auth, requireRole('admin'), asyncHandler(async (req, res) => {
  const [
    userCounts,
    totalListings,
    orderStats,
    categoryDistribution,
    monthlyOrders,
    sellerApplicationTrend,
    pendingSellerApplications,
    approvedSellerApplications,
    rejectedSellerApplications,
    totalCategories,
    totalApprovedSellers,
    totalPendingSellers,
    pendingListings,
    approvedListings,
    soldListings,
    listingsByStatus,
    monthlyListings,
  ] = await Promise.all([
    Users.aggregate([{ $group: { _id: null, totalUsers: { $sum: 1 }, totalSellers: { $sum: { $cond: [{ $eq: ['$role', 'seller'] }, 1, 0] } } } }]).toArray(),
    Listings.countDocuments(),
    Orders.aggregate([{ $group: { _id: null, totalOrders: { $sum: 1 }, revenue: { $sum: { $cond: [{ $eq: ['$paymentStatus', 'paid'] }, '$amount', 0] } } } }]).toArray(),
    Listings.aggregate([
      { $group: { _id: '$categoryId', count: { $sum: 1 } } },
      { $lookup: { from: 'categories', localField: '_id', foreignField: '_id', as: 'category' } },
      { $unwind: { path: '$category', preserveNullAndEmptyArrays: true } },
      { $project: { categoryName: '$category.name', count: 1, _id: 0 } },
    ]).toArray(),
    Orders.aggregate(monthlyTrend({}, 'createdAt', 'amount')).toArray(),
    SellerApplications.aggregate(monthlyTrend({}, 'createdAt')).toArray(),
    SellerApplications.countDocuments({ status: 'pending' }),
    SellerApplications.countDocuments({ status: 'approved' }),
    SellerApplications.countDocuments({ status: 'rejected' }),
    Categories.countDocuments(),
    Users.countDocuments({ role: 'seller', sellerStatus: 'approved' }),
    Users.countDocuments({ role: 'seller', sellerStatus: 'pending' }),
    Listings.countDocuments({ status: 'pending' }),
    Listings.countDocuments({ status: 'approved' }),
    Listings.countDocuments({ status: 'sold' }),
    Listings.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]).toArray(),
    Listings.aggregate(monthlyTrend({}, 'createdAt')).toArray(),
  ]);
  sendSuccess(res, {
    data: {
      totalUsers: userCounts[0]?.totalUsers ?? 0,
      totalSellers: userCounts[0]?.totalSellers ?? 0,
      totalListings,
      totalOrders: orderStats[0]?.totalOrders ?? 0,
      revenue: orderStats[0]?.revenue ?? 0,
      totalCategories,
      totalApprovedSellers,
      totalPendingSellers,
      pendingListings,
      approvedListings,
      soldListings,
      pendingSellerApplications,
      approvedSellerApplications,
      rejectedSellerApplications,
      categoryDistribution,
      listingsByCategory: categoryDistribution,
      listingsByStatus,
      monthlyOrderTrend: monthlyOrders,
      ordersByMonth: monthlyOrders,
      revenueByMonth: monthlyOrders,
      monthlyListingTrend: monthlyListings,
      sellerApplicationTrend,
    },
  });
}));

/* ======================== HOME MODULE ======================== */

const homeRouter = express.Router();
homeRouter.get('/summary', asyncHandler(async (req, res) => {
  const [featuredListings, popularCategories, stats] = await Promise.all([
    Listings.aggregate([
      { $match: { status: 'approved' } },
      { $sort: { featured: -1, createdAt: -1 } },
      { $limit: 8 },
      { $lookup: { from: 'categories', localField: 'categoryId', foreignField: '_id', as: 'category' } },
      { $unwind: { path: '$category', preserveNullAndEmptyArrays: true } },
    ]).toArray(),
    Categories.aggregate([
      { $match: { isActive: true } },
      {
        $lookup: {
          from: 'listings',
          let: { catId: '$_id' },
          pipeline: [
            { $match: { $expr: { $and: [{ $eq: ['$categoryId', '$$catId'] }, { $eq: ['$status', 'approved'] }] } } },
            { $count: 'count' },
          ],
          as: 'listingStats',
        },
      },
      { $addFields: { listingCount: { $ifNull: [{ $arrayElemAt: ['$listingStats.count', 0] }, 0] } } },
      { $project: { listingStats: 0 } },
      { $sort: { listingCount: -1, name: 1 } },
      { $limit: 8 },
    ]).toArray(),
    (async () => {
      const [totalListings, totalSellers, totalOrders] = await Promise.all([
        Listings.countDocuments({ status: 'approved' }),
        Users.countDocuments({ role: 'seller', sellerStatus: 'approved' }),
        Orders.countDocuments(),
      ]);
      return { totalListings, totalSellers, totalOrders };
    })(),
  ]);

  sendSuccess(res, { data: { featuredListings, popularCategories, stats } });
}));

/* ======================== APP WIRING ======================== */

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
// Dev-friendly CORS: configured origins plus any localhost / loopback /
// private-network port — Next dev may run on 3000, 3001, ... and a hardcoded
// single origin made every client apiFetch fail with "Failed to fetch".
const LOCAL_ORIGIN_RE =
  /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\]|192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(:\d+)?$/;
app.use(cors({
  origin: (origin, cb) => {
    const allowed =
      !origin ||
      LOCAL_ORIGIN_RE.test(origin) ||
      origin === CLIENT_ORIGIN ||
      EXTRA_ORIGINS.includes(origin);
    cb(null, allowed);
  },
  credentials: true,
}));
app.use(express.json({ limit: '2mb' }));
app.use(morgan('dev'));

app.get('/', (req, res) => {
  res.send('server is ok');
});

app.use('/api/v1/auth', authRouter);
app.use('/api/v1/categories', categoriesRouter);
app.use('/api/v1/users', usersRouter);
app.use('/api/v1/seller-applications', sellerApplicationsRouter);
app.use('/api/v1/listings', listingsRouter);
app.use('/api/v1/orders', ordersRouter);
app.use('/api/v1/payments', paymentsRouter);
app.use('/api/v1/reviews', reviewsRouter);
app.use('/api/v1/ai', aiRouter);
app.use('/api/v1/analytics', analyticsRouter);
app.use('/api/v1/home', homeRouter);

app.use((req, res, next) => next(ApiError.notFound(`Route not found: ${req.method} ${req.originalUrl}`)));

app.use((err, req, res, next) => {
  if (err instanceof ApiError) return sendError(res, { message: err.message, errors: err.errors, statusCode: err.statusCode });
  if (err.name === 'ZodError') return sendError(res, { message: 'Validation failed', errors: err.errors ?? [err.message], statusCode: 400 });
  if (err.name === 'BSONError' || err.name === 'CastError') return sendError(res, { message: 'Invalid id', statusCode: 400 });
  console.error('[unhandled]', err);
  return sendError(res, { message: 'Internal server error', statusCode: 500 });
});

/* ======================== STARTUP ======================== */

async function start() {
  if (!PAYMENT_CALLBACK_SECRET) {
    // Fix 1: warn loudly; callback endpoint will reject requests until a secret is configured.
    console.warn('[security] PAYMENT_CALLBACK_SECRET is not set. Payment callbacks will be rejected until it is configured.');
  }
  await initCollections();
  await ensureIndexes();
  app.listen(PORT, () => console.log(`server is running ${PORT}`));
}

start();
