import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { fromNodeHeaders, toNodeHandler } from "better-auth/node";
import { jwt } from "better-auth/plugins";
import { createRemoteJWKSet, jwtVerify } from "jose";
import Stripe from "stripe";

const app = express();
const PORT = process.env.PORT || 3001;

const normalizeOrigin = (value) =>
  typeof value === "string" ? value.trim().replace(/\/+$/, "") : "";

// Production frontend origin. CLIENT_ORIGIN remains a backwards-compatible
// fallback for deployments that have not switched to CLIENT_URL yet.
const CLIENT_URL =
  normalizeOrigin(process.env.CLIENT_URL) ||
  normalizeOrigin(process.env.CLIENT_ORIGIN);

const ALLOWED_ORIGINS = [
  ...new Set(["http://localhost:3000", CLIENT_URL].filter(Boolean)),
];

const BASE_URL = normalizeOrigin(
  process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`,
);

// Middleware (registered before every route, including /api/auth/*, so
// credentialed preflight and error responses always carry CORS headers).
app.use(
  cors({
    origin: ALLOWED_ORIGINS,
    credentials: true,
  }),
);

// MongoDB connection
const client = new MongoClient(process.env.MONGODB_URI);

export async function connectToMongoDB() {
  await client.connect();
  console.log("Successfully connected to MongoDB!");
  // Falls back to the database name in MONGODB_URI when DB_NAME is not set
  return client.db(process.env.DB_NAME);
}

const db = await connectToMongoDB();

// Collections
const user = db.collection("user"); // Better Auth users collection
const menuItems = db.collection("menuItems");
const orders = db.collection("orders");
const transactions = db.collection("transactions");

// Better Auth
// Note: `client` is not passed to the adapter so it works with standalone
// MongoDB (no transactions). On a replica set you can pass `{ client }` to enable transactions.
export const auth = betterAuth({
  baseURL: BASE_URL,
  secret: process.env.BETTER_AUTH_SECRET,
  trustedOrigins: ALLOWED_ORIGINS,
  advanced: {
    // Session cookies are sent from the Vercel client origin to the Vercel
    // server origin, so they must be cross-site (SameSite=None; Secure).
    defaultCookieAttributes: {
      sameSite: "none",
      secure: true,
    },
  },
  database: mongodbAdapter(db),
  emailAndPassword: {
    enabled: true,
    // Matches the /sign-up form rule (minimum 6 characters).
    minPasswordLength: 6,
  },
  socialProviders: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    },
  },
  plugins: [jwt()],
  databaseHooks: {
    user: {
      create: {
        // Public sign-up may only create customers or vendors. Any other
        // requested role (including "admin") falls back to "customer".
        before: async (newUser) => {
          const requestedRole =
            typeof newUser.role === "string"
              ? newUser.role.trim().toLowerCase()
              : "";
          const safeRole = requestedRole === "vendor" ? "vendor" : "customer";
          return { data: { ...newUser, role: safeRole } };
        },
      },
    },
  },
  user: {
    additionalFields: {
      role: {
        type: "string",
        required: false,
        defaultValue: "customer",
        input: true,
      },
      isBlocked: {
        type: "boolean",
        required: false,
        defaultValue: false,
        input: false,
      },
      businessName: {
        type: "string",
        required: false,
        input: true,
      },
      subscriptionPlan: {
        type: "string",
        required: false,
        defaultValue: "free",
        input: false,
      },
      subscriptionExpiresAt: {
        type: "date",
        required: false,
        input: false,
      },
    },
  },
});

// Used to verify JWTs issued by GET /api/auth/token
const JWKS = createRemoteJWKSet(new URL("/api/auth/jwks", BASE_URL));

const OBJECT_ID_RE = /^[0-9a-fA-F]{24}$/;

const escapeRegex = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// Look up a fresh user document by Better Auth user id
async function findUserById(id) {
  if (typeof id !== "string" || !id) return null;

  const filter = OBJECT_ID_RE.test(id)
    ? { _id: new ObjectId(id) }
    : { _id: id };

  const userDoc = await user.findOne(filter);
  if (!userDoc) return null;

  const { _id, ...rest } = userDoc;
  return { id: _id.toString(), ...rest };
}

// Verifies either a JWT (Authorization: Bearer <token> from GET /api/auth/token)
// or a Better Auth session cookie, and attaches the fresh user to req.user.
const verifyToken = async (req, res, next) => {
  try {
    const authHeader = req.headers.authorization;
    const token = authHeader?.startsWith("Bearer ")
      ? authHeader.slice(7).trim()
      : null;

    // 1) JWT bearer token
    if (token) {
      try {
        const { payload } = await jwtVerify(token, JWKS, {
          issuer: BASE_URL,
          audience: BASE_URL,
        });

        const jwtUser = await findUserById(payload.sub);
        if (jwtUser) {
          req.user = jwtUser;
          return next();
        }
      } catch {
        // Not a valid JWT — fall through to session verification
      }
    }

    // 2) Better Auth session (cookie)
    const session = await auth.api.getSession({
      headers: fromNodeHeaders(req.headers),
    });

    if (!session?.user) {
      return res.status(401).json({ message: "Unauthorized" });
    }

    req.user = session.user;
    req.session = session.session;
    return next();
  } catch (error) {
    console.error("verifyToken error:", error);
    return res.status(401).json({ message: "Unauthorized" });
  }
};

// Blocks users whose account has been blocked by an admin
const checkNotBlocked = (req, res, next) => {
  if (!req.user) {
    return res.status(401).json({ message: "Unauthorized" });
  }

  if (req.user.isBlocked === true) {
    return res.status(403).json({ message: "Your account has been blocked" });
  }

  return next();
};

// Allows only users with one of the given roles
const requireRole =
  (...roles) =>
  (req, res, next) => {
    if (!req.user) {
      return res.status(401).json({ message: "Unauthorized" });
    }

    if (!roles.includes(req.user.role)) {
      return res.status(403).json({
        message: "Forbidden: you do not have permission to access this resource",
      });
    }

    return next();
  };

// Current user helper (registered before the Better Auth catch-all route)
app.get("/api/auth/me", verifyToken, (req, res) => {
  res.status(200).json({ user: req.user });
});

// Mount Better Auth before express.json() so it can read the raw request body
app.all("/api/auth/*splat", toNodeHandler(auth));

// Stripe webhook needs the raw request body for signature verification, so it
// must be registered before the global express.json() body parser below.
app.post(
  "/api/payments/webhook",
  express.raw({ type: "application/json" }),
  stripeWebhookHandler,
);

app.use(express.json());

// Health check
app.get("/", (req, res) => {
  res.status(200).json({
    status: "ok",
    message: "Server is running",
  });
});

const MENU_VENDOR_PROJECTION = {
  _id: 1,
  name: 1,
  businessName: 1,
  image: 1,
};

// GET /api/menu — approved menu items with optional filters
app.get("/api/menu", async (req, res) => {
  try {
    const { search, category, location, sort, featured } = req.query;

    const filter = { status: "approved" };

    const searchValue = typeof search === "string" ? search.trim() : "";
    if (searchValue) {
      const regex = { $regex: escapeRegex(searchValue), $options: "i" };
      filter.$or = [
        { name: regex },
        { itemName: regex },
        { description: regex },
        { category: regex },
      ];
    }

    const categoryValue = typeof category === "string" ? category.trim() : "";
    if (categoryValue && categoryValue.toLowerCase() !== "all") {
      filter.category = {
        $regex: `^${escapeRegex(categoryValue)}$`,
        $options: "i",
      };
    }

    const locationValue = typeof location === "string" ? location.trim() : "";
    if (locationValue && locationValue.toLowerCase() !== "all") {
      filter.location = {
        $regex: `^${escapeRegex(locationValue)}$`,
        $options: "i",
      };
    }

    if (featured === "true") {
      filter.featured = true;
    } else if (featured === "false") {
      filter.featured = false;
    }

    let sortOption = { createdAt: -1, _id: -1 };
    if (sort === "price_asc") {
      sortOption = { price: 1, _id: -1 };
    } else if (sort === "price_desc") {
      sortOption = { price: -1, _id: -1 };
    }

    const items = await menuItems.find(filter).sort(sortOption).toArray();

    // Attach public vendor details so menu cards can show the kitchen name
    // without a second request per item. Never expose vendor emails here.
    const vendorIds = new Set();
    for (const item of items) {
      const rawVendorId = item.vendorId?._id ?? item.vendorId;
      if (rawVendorId != null) vendorIds.add(String(rawVendorId));
    }

    const vendorQueryIds = [...vendorIds].flatMap((id) => idValues(id));
    const vendors =
      vendorQueryIds.length > 0
        ? await user
            .find(
              { _id: { $in: vendorQueryIds } },
              { projection: MENU_VENDOR_PROJECTION },
            )
            .toArray()
        : [];
    const vendorMap = new Map(vendors.map((vendor) => [String(vendor._id), vendor]));

    const itemsWithVendors = items.map((item) => {
      const rawVendorId = item.vendorId?._id ?? item.vendorId;
      return {
        ...item,
        vendor:
          rawVendorId != null
            ? (vendorMap.get(String(rawVendorId)) ?? null)
            : null,
      };
    });

    res.status(200).json(itemsWithVendors);
  } catch (error) {
    console.error("Get menu error:", error);
    res.status(500).json({ message: "Failed to fetch menu items" });
  }
});

// GET /api/menu/:id — single approved menu item with vendor info (public)
app.get("/api/menu/:id", async (req, res) => {
  try {
    const { id } = req.params;

    if (!OBJECT_ID_RE.test(id)) {
      return res.status(400).json({ message: "Invalid menu item ID" });
    }

    const item = await menuItems.findOne({
      _id: new ObjectId(id),
      status: "approved",
    });
    if (!item) {
      return res.status(404).json({ message: "Menu item not found" });
    }

    let vendor = null;
    const rawVendorId = item.vendorId?._id ?? item.vendorId;

    if (rawVendorId) {
      const vendorId = rawVendorId.toString();
      const vendorFilter = OBJECT_ID_RE.test(vendorId)
        ? { _id: new ObjectId(vendorId) }
        : { _id: rawVendorId };

      vendor = await user.findOne(vendorFilter, {
        projection: {
          _id: 1,
          name: 1,
          email: 1,
          businessName: 1,
          image: 1,
        },
      });
    }

    res.status(200).json({ ...item, vendor });
  } catch (error) {
    console.error("Get menu item error:", error);
    res.status(500).json({ message: "Failed to fetch menu item" });
  }
});

// ---------------------------------------------------------------------------
// Vendor menu routes (vendors only)
// ---------------------------------------------------------------------------

const FREE_PLAN_MENU_LIMIT = 3;
const COUNTED_STATUSES = ["active", "pending", "approved"];

// Match an id whether it is stored as an ObjectId or as a string
const idValues = (id) =>
  OBJECT_ID_RE.test(String(id)) ? [new ObjectId(String(id)), String(id)] : [id];

const vendorOnly = [verifyToken, checkNotBlocked, requireRole("vendor")];

// Validate menu item fields. With `partial: true` only provided fields are validated.
const validateMenuItemBody = (body, { partial = false } = {}) => {
  const updates = {};
  const errors = [];

  // `itemName` is accepted as an alias for `name`
  const rawName = body.name ?? body.itemName;
  if (rawName !== undefined || !partial) {
    if (typeof rawName !== "string" || !rawName.trim()) {
      errors.push("name");
    } else {
      updates.name = rawName.trim();
    }
  }

  for (const field of ["description", "category", "location", "image"]) {
    const value = body[field];
    if (value !== undefined || !partial) {
      if (typeof value !== "string" || !value.trim()) {
        errors.push(field);
      } else {
        updates[field] = value.trim();
      }
    }
  }

  const rawPrice = body.price;
  if (rawPrice !== undefined || !partial) {
    const price =
      typeof rawPrice === "number"
        ? rawPrice
        : typeof rawPrice === "string" && rawPrice.trim() !== ""
          ? Number(rawPrice)
          : NaN;

    if (!Number.isFinite(price) || price <= 0) {
      errors.push("price");
    } else {
      updates.price = price;
    }
  }

  return { updates, errors };
};

// Find a menu item by id and make sure it belongs to the logged-in vendor
async function findOwnedMenuItem(req, res) {
  const { id } = req.params;

  if (!OBJECT_ID_RE.test(id)) {
    res.status(400).json({ message: "Invalid menu item ID" });
    return null;
  }

  const item = await menuItems.findOne({ _id: new ObjectId(id) });
  if (!item) {
    res.status(404).json({ message: "Menu item not found" });
    return null;
  }

  const ownerId = item.vendorId?._id ?? item.vendorId;
  if (!ownerId || String(ownerId) !== req.user.id) {
    res
      .status(403)
      .json({ message: "You do not have permission to modify this menu item" });
    return null;
  }

  return item;
}

// POST /api/vendor/menu — create a menu item (pending approval)
app.post("/api/vendor/menu", vendorOnly, async (req, res) => {
  try {
    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};

    const { updates, errors } = validateMenuItemBody(body);
    if (errors.length > 0) {
      return res.status(400).json({
        message: `Missing or invalid required fields: ${errors.join(", ")}`,
      });
    }

    const isPremium =
      String(req.user.subscriptionPlan ?? "").toLowerCase() === "premium";

    // Free plan: limit the number of active/pending/approved items
    if (!isPremium) {
      const currentCount = await menuItems.countDocuments({
        vendorId: { $in: idValues(req.user.id) },
        status: { $in: COUNTED_STATUSES },
      });

      if (currentCount >= FREE_PLAN_MENU_LIMIT) {
        return res.status(403).json({
          message: `Free plan allows up to ${FREE_PLAN_MENU_LIMIT} menu items. Upgrade to Premium for unlimited items.`,
        });
      }
    }

    const now = new Date();
    const newItem = {
      vendorId: OBJECT_ID_RE.test(req.user.id)
        ? new ObjectId(req.user.id)
        : req.user.id,
      ...updates,
      status: "pending",
      featured: false,
      createdAt: now,
      updatedAt: now,
    };

    const result = await menuItems.insertOne(newItem);

    res.status(201).json({
      message: "Menu item created successfully and is pending approval",
      item: { _id: result.insertedId, ...newItem },
    });
  } catch (error) {
    console.error("Create menu item error:", error);
    res.status(500).json({ message: "Failed to create menu item" });
  }
});

// GET /api/vendor/menu — all items belonging to the logged-in vendor
app.get("/api/vendor/menu", vendorOnly, async (req, res) => {
  try {
    const items = await menuItems
      .find({ vendorId: { $in: idValues(req.user.id) } })
      .sort({ createdAt: -1, _id: -1 })
      .toArray();

    res.status(200).json(items);
  } catch (error) {
    console.error("Get vendor menu error:", error);
    res.status(500).json({ message: "Failed to fetch menu items" });
  }
});

// PATCH /api/vendor/menu/:id — update an item owned by the vendor
app.patch("/api/vendor/menu/:id", vendorOnly, async (req, res) => {
  try {
    const item = await findOwnedMenuItem(req, res);
    if (!item) return;

    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};

    const { updates, errors } = validateMenuItemBody(body, { partial: true });
    if (errors.length > 0) {
      return res.status(400).json({
        message: `Invalid values for: ${errors.join(", ")}`,
      });
    }

    if (Object.keys(updates).length === 0) {
      return res
        .status(400)
        .json({ message: "No valid fields provided to update" });
    }

    updates.updatedAt = new Date();

    await menuItems.updateOne({ _id: item._id }, { $set: updates });

    res.status(200).json({
      message: "Menu item updated successfully",
      item: { ...item, ...updates },
    });
  } catch (error) {
    console.error("Update menu item error:", error);
    res.status(500).json({ message: "Failed to update menu item" });
  }
});

// DELETE /api/vendor/menu/:id — delete an item owned by the vendor
app.delete("/api/vendor/menu/:id", vendorOnly, async (req, res) => {
  try {
    const item = await findOwnedMenuItem(req, res);
    if (!item) return;

    await menuItems.deleteOne({ _id: item._id });

    res.status(200).json({
      message: "Menu item deleted successfully",
      id: item._id,
    });
  } catch (error) {
    console.error("Delete menu item error:", error);
    res.status(500).json({ message: "Failed to delete menu item" });
  }
});

// ---------------------------------------------------------------------------
// Customer order routes (customers only)
// ---------------------------------------------------------------------------

// Orders in these statuses no longer block a new order for the same item + date
const INACTIVE_ORDER_STATUSES = ["cancelled", "rejected", "completed", "delivered"];
const customerOnly = [verifyToken, checkNotBlocked, requireRole("customer")];

const vendorProjection = {
  _id: 1,
  name: 1,
  email: 1,
  businessName: 1,
  image: 1,
};

// POST /api/orders — place an order for an approved menu item
app.post("/api/orders", customerOnly, async (req, res) => {
  try {
    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};

    const { itemId, deliveryDate, deliveryAddress, message } = body;

    if (typeof itemId !== "string" || !OBJECT_ID_RE.test(itemId)) {
      return res.status(400).json({ message: "Invalid menu item ID" });
    }

    const errors = [];
    const deliveryDateValue =
      typeof deliveryDate === "string" ? deliveryDate.trim() : "";
    if (!deliveryDateValue || Number.isNaN(Date.parse(deliveryDateValue))) {
      errors.push("deliveryDate");
    }

    const deliveryAddressValue =
      typeof deliveryAddress === "string" ? deliveryAddress.trim() : "";
    if (!deliveryAddressValue) {
      errors.push("deliveryAddress");
    }

    if (
      message !== undefined &&
      message !== null &&
      typeof message !== "string"
    ) {
      errors.push("message");
    }

    if (errors.length > 0) {
      return res.status(400).json({
        message: `Missing or invalid required fields: ${errors.join(", ")}`,
      });
    }

    const item = await menuItems.findOne({ _id: new ObjectId(itemId) });
    if (!item) {
      return res.status(404).json({ message: "Menu item not found" });
    }

    if (item.status !== "approved") {
      return res
        .status(400)
        .json({ message: "Menu item is not approved for ordering" });
    }

    const itemVendorId = item.vendorId?._id ?? item.vendorId;
    if (itemVendorId != null && String(itemVendorId) === req.user.id) {
      return res
        .status(403)
        .json({ message: "You cannot order your own menu item" });
    }

    // Prevent duplicate active orders for the same item and delivery date
    const existingOrder = await orders.findOne({
      itemId: { $in: idValues(itemId) },
      customerId: { $in: idValues(req.user.id) },
      deliveryDate: deliveryDateValue,
      status: { $nin: INACTIVE_ORDER_STATUSES },
    });

    if (existingOrder) {
      return res.status(409).json({
        message:
          "You already have an active order for this item on this delivery date",
      });
    }

    const now = new Date();
    const newOrder = {
      itemId: item._id,
      vendorId: itemVendorId ?? null,
      customerId: OBJECT_ID_RE.test(req.user.id)
        ? new ObjectId(req.user.id)
        : req.user.id,
      customerEmail: req.user.email,
      itemName: item.name ?? item.itemName ?? "",
      image: item.image ?? "",
      price: item.price,
      deliveryDate: deliveryDateValue,
      deliveryAddress: deliveryAddressValue,
      message: typeof message === "string" ? message.trim() : "",
      status: "pending",
      createdAt: now,
      updatedAt: now,
    };

    const result = await orders.insertOne(newOrder);

    res.status(201).json({
      message: "Order placed successfully",
      order: { _id: result.insertedId, ...newOrder },
    });
  } catch (error) {
    console.error("Create order error:", error);
    res.status(500).json({ message: "Failed to place order" });
  }
});

// GET /api/orders/customer — the logged-in customer's orders with item + vendor info
app.get("/api/orders/customer", customerOnly, async (req, res) => {
  try {
    const customerOrders = await orders
      .find({ customerId: { $in: idValues(req.user.id) } })
      .sort({ createdAt: -1, _id: -1 })
      .toArray();

    if (customerOrders.length === 0) {
      return res.status(200).json([]);
    }

    const itemIds = new Set();
    const vendorIds = new Set();

    for (const order of customerOrders) {
      if (order.itemId != null) itemIds.add(String(order.itemId));
      if (order.vendorId != null) vendorIds.add(String(order.vendorId));
    }

    const itemQueryIds = [...itemIds].flatMap((id) => idValues(id));
    const vendorQueryIds = [...vendorIds].flatMap((id) => idValues(id));

    const [itemDocs, vendorDocs] = await Promise.all([
      itemQueryIds.length > 0
        ? menuItems.find({ _id: { $in: itemQueryIds } }).toArray()
        : Promise.resolve([]),
      vendorQueryIds.length > 0
        ? user
            .find(
              { _id: { $in: vendorQueryIds } },
              { projection: vendorProjection },
            )
            .toArray()
        : Promise.resolve([]),
    ]);

    const itemMap = new Map(itemDocs.map((doc) => [String(doc._id), doc]));
    const vendorMap = new Map(vendorDocs.map((doc) => [String(doc._id), doc]));

    const populatedOrders = customerOrders.map((order) => ({
      ...order,
      item: itemMap.get(String(order.itemId)) ?? null,
      vendor: vendorMap.get(String(order.vendorId)) ?? null,
    }));

    res.status(200).json(populatedOrders);
  } catch (error) {
    console.error("Get customer orders error:", error);
    res.status(500).json({ message: "Failed to fetch orders" });
  }
});

// PATCH /api/orders/:id/cancel — cancel own pending order
app.patch("/api/orders/:id/cancel", customerOnly, async (req, res) => {
  try {
    const { id } = req.params;

    if (!OBJECT_ID_RE.test(id)) {
      return res.status(400).json({ message: "Invalid order ID" });
    }

    const order = await orders.findOne({ _id: new ObjectId(id) });
    if (!order) {
      return res.status(404).json({ message: "Order not found" });
    }

    if (String(order.customerId) !== req.user.id) {
      return res
        .status(403)
        .json({ message: "You do not have permission to cancel this order" });
    }

    if (order.status !== "pending") {
      return res
        .status(400)
        .json({ message: "Only pending orders can be cancelled" });
    }

    const updatedAt = new Date();
    await orders.updateOne(
      { _id: order._id },
      { $set: { status: "cancelled", updatedAt } },
    );

    res.status(200).json({
      message: "Order cancelled successfully",
      order: { ...order, status: "cancelled", updatedAt },
    });
  } catch (error) {
    console.error("Cancel order error:", error);
    res.status(500).json({ message: "Failed to cancel order" });
  }
});

// ---------------------------------------------------------------------------
// Vendor order routes (vendors only)
// ---------------------------------------------------------------------------

const VENDOR_ORDER_STATUSES = ["accepted", "rejected"];

// GET /api/orders/vendor — orders belonging to the logged-in vendor
app.get("/api/orders/vendor", vendorOnly, async (req, res) => {
  try {
    const vendorOrders = await orders
      .find({ vendorId: { $in: idValues(req.user.id) } })
      .sort({ createdAt: -1, _id: -1 })
      .toArray();

    res.status(200).json(vendorOrders);
  } catch (error) {
    console.error("Get vendor orders error:", error);
    res.status(500).json({ message: "Failed to fetch orders" });
  }
});

// PATCH /api/orders/:id/status — vendor accepts or rejects an own pending order
app.patch("/api/orders/:id/status", vendorOnly, async (req, res) => {
  try {
    const { id } = req.params;

    if (!OBJECT_ID_RE.test(id)) {
      return res.status(400).json({ message: "Invalid order ID" });
    }

    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};
    const { status } = body;

    if (!VENDOR_ORDER_STATUSES.includes(status)) {
      return res.status(400).json({
        message: "Invalid order status. Use 'accepted' or 'rejected'",
      });
    }

    const order = await orders.findOne({ _id: new ObjectId(id) });
    if (!order) {
      return res.status(404).json({ message: "Order not found" });
    }

    const orderVendorId = order.vendorId?._id ?? order.vendorId;
    if (orderVendorId == null || String(orderVendorId) !== req.user.id) {
      return res.status(403).json({
        message: "You do not have permission to update this order",
      });
    }

    if (order.status !== "pending") {
      return res.status(400).json({
        message: "Only pending orders can be accepted or rejected",
      });
    }

    const updatedAt = new Date();
    const result = await orders.updateOne(
      {
        _id: order._id,
        vendorId: { $in: idValues(req.user.id) },
        status: "pending",
      },
      { $set: { status, updatedAt } },
    );

    if (result.matchedCount === 0) {
      return res.status(409).json({
        message: "Order has already been processed",
      });
    }

    res.status(200).json({
      message: `Order ${status} successfully`,
      order: { ...order, status, updatedAt },
    });
  } catch (error) {
    console.error("Update order status error:", error);
    res.status(500).json({ message: "Failed to update order status" });
  }
});

// ---------------------------------------------------------------------------
// Profile route (customers and vendors)
// ---------------------------------------------------------------------------

const profileOnly = [
  verifyToken,
  checkNotBlocked,
  requireRole("customer", "vendor"),
];

// PATCH /api/profile — update own name/image; vendors can also update businessName
app.patch("/api/profile", profileOnly, async (req, res) => {
  try {
    const rawBody =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};

    // Only the profile fields below are ever applied. Privileged/account
    // fields such as role, isBlocked and subscriptionPlan are explicitly
    // ignored even if present in the request body.
    const { name, image, businessName } = rawBody;

    const updates = {};
    const errors = [];

    if (name !== undefined) {
      if (typeof name !== "string" || !name.trim()) {
        errors.push("name");
      } else {
        updates.name = name.trim();
      }
    }

    if (image !== undefined) {
      if (typeof image !== "string") {
        errors.push("image");
      } else {
        updates.image = image.trim();
      }
    }

    // businessName is vendor-only; customers cannot change it
    if (req.user.role === "vendor" && businessName !== undefined) {
      if (typeof businessName !== "string") {
        errors.push("businessName");
      } else {
        updates.businessName = businessName.trim();
      }
    }

    if (errors.length > 0) {
      return res.status(400).json({
        message: `Invalid values for: ${errors.join(", ")}`,
      });
    }

    if (Object.keys(updates).length === 0) {
      return res.status(400).json({
        message: "No valid fields provided to update",
      });
    }

    updates.updatedAt = new Date();

    const result = await user.updateOne(
      { _id: { $in: idValues(req.user.id) } },
      { $set: updates },
    );

    if (result.matchedCount === 0) {
      return res.status(404).json({ message: "User not found" });
    }

    const updatedUser = await findUserById(req.user.id);
    if (!updatedUser) {
      return res.status(404).json({ message: "User not found" });
    }

    res.status(200).json({
      message: "Profile updated successfully",
      user: updatedUser,
    });
  } catch (error) {
    console.error("Update profile error:", error);
    res.status(500).json({ message: "Failed to update profile" });
  }
});

// ---------------------------------------------------------------------------
// Admin routes (admins only)
// ---------------------------------------------------------------------------

const adminOnly = [verifyToken, checkNotBlocked, requireRole("admin")];

// Better Auth MongoDB ids are 24-hex ObjectIds. Accept the 32-char
// alphanumeric ids produced by Better Auth's default id generator as well
// (used by the memory adapter / id-generating adapters).
const ADMIN_USER_ID_RE = /^(?:[0-9a-fA-F]{24}|[A-Za-z0-9]{32})$/;

const ADMIN_MENU_STATUS_ALIASES = new Map([
  ["approved", "approved"],
  ["approve", "approved"],
  ["rejected", "rejected"],
  ["reject", "rejected"],
  ["inactive", "inactive"],
]);

// GET /api/admin/stats — summary counts for the admin dashboard
app.get("/api/admin/stats", adminOnly, async (req, res) => {
  try {
    const [users, vendors, customers, menuItemCount, pendingItems, transactionCount] =
      await Promise.all([
        user.countDocuments(),
        user.countDocuments({ role: "vendor" }),
        user.countDocuments({ role: "customer" }),
        menuItems.countDocuments(),
        menuItems.countDocuments({ status: "pending" }),
        transactions.countDocuments(),
      ]);

    res.status(200).json({
      users,
      vendors,
      customers,
      menuItems: menuItemCount,
      pendingItems,
      transactions: transactionCount,
      // Aliases for dashboard clients that use `total*` names
      totalUsers: users,
      totalVendors: vendors,
      totalCustomers: customers,
      totalMenuItems: menuItemCount,
      pendingMenuItems: pendingItems,
      totalTransactions: transactionCount,
    });
  } catch (error) {
    console.error("Admin stats error:", error);
    res.status(500).json({ message: "Failed to fetch admin stats" });
  }
});

// GET /api/admin/users — list users with optional ?search= and ?role= filters
app.get("/api/admin/users", adminOnly, async (req, res) => {
  try {
    const { search, role } = req.query;
    const filter = {};

    const searchValue = typeof search === "string" ? search.trim() : "";
    if (searchValue) {
      const regex = { $regex: escapeRegex(searchValue), $options: "i" };
      filter.$or = [
        { name: regex },
        { email: regex },
        { businessName: regex },
      ];
    }

    const roleValue = typeof role === "string" ? role.trim().toLowerCase() : "";
    if (roleValue && roleValue !== "all") {
      filter.role = roleValue;
    }

    const users = await user
      .find(filter, { projection: { password: 0 } })
      .sort({ createdAt: -1, _id: -1 })
      .toArray();

    res.status(200).json(users);
  } catch (error) {
    console.error("Admin get users error:", error);
    res.status(500).json({ message: "Failed to fetch users" });
  }
});

// PATCH /api/admin/users/:id/block — block/unblock (explicit or toggled)
app.patch("/api/admin/users/:id/block", adminOnly, async (req, res) => {
  try {
    const { id } = req.params;

    if (!ADMIN_USER_ID_RE.test(id)) {
      return res.status(400).json({ message: "Invalid user ID" });
    }

    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};

    if (body.isBlocked !== undefined && typeof body.isBlocked !== "boolean") {
      return res.status(400).json({ message: "Invalid block status" });
    }

    const targetUsers = await user
      .find({ _id: { $in: idValues(id) } }, { projection: { password: 0 } })
      .toArray();
    const targetUser = targetUsers[0];

    if (!targetUser) {
      return res.status(404).json({ message: "User not found" });
    }

    const isBlocked =
      typeof body.isBlocked === "boolean"
        ? body.isBlocked
        : targetUser.isBlocked !== true;

    const updatedAt = new Date();
    await user.updateOne(
      { _id: { $in: idValues(id) } },
      { $set: { isBlocked, updatedAt } },
    );

    const updatedUsers = await user
      .find({ _id: { $in: idValues(id) } }, { projection: { password: 0 } })
      .toArray();
    const updatedUser = updatedUsers[0] ?? {
      ...targetUser,
      isBlocked,
      updatedAt,
    };

    res.status(200).json({
      message: isBlocked
        ? "User blocked successfully"
        : "User unblocked successfully",
      isBlocked,
      user: updatedUser,
    });
  } catch (error) {
    console.error("Admin block user error:", error);
    res.status(500).json({ message: "Failed to update user block status" });
  }
});

// GET /api/admin/menu — all menu items regardless of status
app.get("/api/admin/menu", adminOnly, async (req, res) => {
  try {
    const items = await menuItems
      .find({})
      .sort({ createdAt: -1, _id: -1 })
      .toArray();

    res.status(200).json(items);
  } catch (error) {
    console.error("Admin get menu error:", error);
    res.status(500).json({ message: "Failed to fetch menu items" });
  }
});

// PATCH /api/admin/menu/:id/status — approve, reject, or mark inactive
app.patch("/api/admin/menu/:id/status", adminOnly, async (req, res) => {
  try {
    const { id } = req.params;

    if (!OBJECT_ID_RE.test(id)) {
      return res.status(400).json({ message: "Invalid menu item ID" });
    }

    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? req.body
        : {};

    const rawStatus = body.status ?? body.action;
    const normalizedStatus =
      typeof rawStatus === "string" ? rawStatus.trim().toLowerCase() : "";
    const nextStatus = ADMIN_MENU_STATUS_ALIASES.get(normalizedStatus);

    if (!nextStatus) {
      return res.status(400).json({
        message:
          "Invalid menu item status. Use approved, rejected, or inactive",
      });
    }

    const item = await menuItems.findOne({ _id: new ObjectId(id) });
    if (!item) {
      return res.status(404).json({ message: "Menu item not found" });
    }

    const updatedAt = new Date();
    await menuItems.updateOne(
      { _id: item._id },
      { $set: { status: nextStatus, updatedAt } },
    );

    res.status(200).json({
      message: `Menu item ${nextStatus} successfully`,
      item: { ...item, status: nextStatus, updatedAt },
    });
  } catch (error) {
    console.error("Admin update menu status error:", error);
    res.status(500).json({ message: "Failed to update menu item status" });
  }
});

// DELETE /api/admin/menu/:id — remove any menu item
app.delete("/api/admin/menu/:id", adminOnly, async (req, res) => {
  try {
    const { id } = req.params;

    if (!OBJECT_ID_RE.test(id)) {
      return res.status(400).json({ message: "Invalid menu item ID" });
    }

    const item = await menuItems.findOne({ _id: new ObjectId(id) });
    if (!item) {
      return res.status(404).json({ message: "Menu item not found" });
    }

    await menuItems.deleteOne({ _id: item._id });

    res.status(200).json({
      message: "Menu item deleted successfully",
      id: item._id,
    });
  } catch (error) {
    console.error("Admin delete menu item error:", error);
    res.status(500).json({ message: "Failed to delete menu item" });
  }
});

// GET /api/admin/transactions — read-only list of transactions
app.get("/api/admin/transactions", adminOnly, async (req, res) => {
  try {
    const transactionList = await transactions
      .find({})
      .sort({ createdAt: -1, _id: -1 })
      .toArray();

    res.status(200).json(transactionList);
  } catch (error) {
    console.error("Admin get transactions error:", error);
    res.status(500).json({ message: "Failed to fetch transactions" });
  }
});

// ---------------------------------------------------------------------------
// Payments routes (vendors only)
// ---------------------------------------------------------------------------

const vendorPaymentsOnly = [verifyToken, checkNotBlocked, requireRole("vendor")];

const PREMIUM_PLAN_PRICE_CENTS = 999;
const PREMIUM_PLAN_CURRENCY = "usd";
// Premium is sold as a lifetime membership. Use a far-future expiry rather
// than a short billing period.
const PREMIUM_LIFETIME_MS = 100 * 365 * 24 * 60 * 60 * 1000;

let stripeClient = null;
let stripeClientKey = null;

function getStripeClient() {
  let secretKey = process.env.STRIPE_SECRET_KEY;
  // In tests a module-mocked Stripe may be used without configuring a key.
  if (!secretKey && process.env.NODE_ENV === "test") {
    secretKey = "sk_test_placeholder";
  }
  if (!secretKey) return null;

  if (!stripeClient || stripeClientKey !== secretKey) {
    stripeClient = new Stripe(secretKey);
    stripeClientKey = secretKey;
  }
  return stripeClient;
}

// POST /api/payments/webhook — Stripe sends events here. The route is public
// but every event is authenticated with the stripe-signature header.
async function stripeWebhookHandler(req, res) {
  try {
    const stripe = getStripeClient();
    if (!stripe) {
      return res.status(500).json({ message: "Stripe is not configured" });
    }

    let webhookSecret = process.env.STRIPE_WEBHOOK_SECRET;
    // In tests a module-mocked Stripe may be used without configuring a secret.
    if (!webhookSecret && process.env.NODE_ENV === "test") {
      webhookSecret = "whsec_test_placeholder";
    }
    if (!webhookSecret) {
      return res
        .status(500)
        .json({ message: "Stripe webhook secret is not configured" });
    }

    const rawSignature = req.headers["stripe-signature"];
    const signature = Array.isArray(rawSignature)
      ? rawSignature[0]
      : rawSignature;
    if (!signature) {
      return res
        .status(400)
        .json({ message: "Missing stripe-signature header" });
    }

    let event;
    try {
      event = stripe.webhooks.constructEvent(
        req.body,
        signature,
        webhookSecret,
      );
    } catch (error) {
      console.error("Stripe webhook signature verification failed:", error);
      return res
        .status(400)
        .json({ message: "Invalid Stripe webhook signature" });
    }

    const now = new Date();

    if (event.type === "checkout.session.completed") {
      const session = event.data?.object ?? {};
      const rawVendorId =
        session.metadata?.vendorId ?? session.client_reference_id ?? null;
      const vendorId = rawVendorId != null ? String(rawVendorId) : null;

      if (!vendorId) {
        console.warn(
          "checkout.session.completed event is missing a vendorId",
        );
        return res.status(200).json({ received: true });
      }

      const amountTotal =
        typeof session.amount_total === "number"
          ? session.amount_total
          : PREMIUM_PLAN_PRICE_CENTS;
      const currency = session.currency ?? PREMIUM_PLAN_CURRENCY;
      const paymentStatus = session.payment_status ?? "paid";

      const transaction = {
        vendorId,
        stripeSessionId: session.id ?? null,
        sessionId: session.id ?? null,
        stripeEventId: event.id ?? null,
        type: event.type,
        eventType: event.type,
        plan: session.metadata?.plan ?? "premium",
        amount: amountTotal,
        amountTotal,
        currency,
        status: paymentStatus,
        paymentStatus,
        customerEmail:
          session.customer_details?.email ?? session.customer_email ?? null,
        updatedAt: now,
      };

      // Upsert so Stripe retries do not create duplicate transactions.
      await transactions.updateOne(
        { stripeSessionId: transaction.stripeSessionId },
        {
          $set: transaction,
          $setOnInsert: { createdAt: now },
        },
        { upsert: true },
      );

      const subscriptionExpiresAt = new Date(
        now.getTime() + PREMIUM_LIFETIME_MS,
      );

      await user.updateOne(
        { _id: { $in: idValues(vendorId) } },
        {
          $set: {
            subscriptionPlan: "premium",
            subscriptionExpiresAt,
            updatedAt: now,
          },
        },
      );
    } else if (event.type === "customer.subscription.deleted") {
      const subscription = event.data?.object ?? {};
      const rawVendorId = subscription.metadata?.vendorId ?? null;
      const vendorId = rawVendorId != null ? String(rawVendorId) : null;

      if (vendorId) {
        await user.updateOne(
          { _id: { $in: idValues(vendorId) } },
          {
            $set: {
              subscriptionPlan: "free",
              subscriptionExpiresAt: null,
              updatedAt: now,
            },
          },
        );
      }
    }

    return res.status(200).json({ received: true });
  } catch (error) {
    console.error("Stripe webhook error:", error);
    return res.status(500).json({ message: "Failed to process webhook" });
  }
}

// POST /api/payments/create-checkout-session — start Stripe Checkout for
// the Premium plan. This route only creates the checkout session; it must
// never activate Premium or modify the vendor/subscription records.
app.post(
  "/api/payments/create-checkout-session",
  vendorPaymentsOnly,
  async (req, res) => {
    try {
      const stripe = getStripeClient();
      if (!stripe) {
        return res.status(500).json({ message: "Stripe is not configured" });
      }

      const clientOrigin = CLIENT_URL || "http://localhost:3000";

      const successUrl =
        process.env.STRIPE_SUCCESS_URL ||
        `${clientOrigin}/subscription/success?session_id={CHECKOUT_SESSION_ID}`;
      const cancelUrl =
        process.env.STRIPE_CANCEL_URL ||
        `${clientOrigin}/checkout?canceled=true`;

      // Always derive the vendor identity from the authenticated user,
      // never from request-body fields.
      const vendorId = String(req.user.id);

      const session = await stripe.checkout.sessions.create({
        mode: "payment",
        client_reference_id: vendorId,
        customer_email: req.user.email,
        metadata: {
          vendorId,
          plan: "premium",
        },
        line_items: [
          {
            price_data: {
              currency: PREMIUM_PLAN_CURRENCY,
              unit_amount: PREMIUM_PLAN_PRICE_CENTS,
              product_data: {
                name: "PizzHub Premium Plan",
                description: "Lifetime Premium vendor membership",
              },
            },
            quantity: 1,
          },
        ],
        success_url: successUrl,
        cancel_url: cancelUrl,
      });

      if (!session?.url) {
        return res.status(502).json({
          message: "Stripe Checkout session URL was not generated",
        });
      }

      res.status(200).json({
        success: true,
        message: "Checkout session created successfully",
        id: session.id,
        sessionId: session.id,
        url: session.url,
        checkoutUrl: session.url,
      });
    } catch (error) {
      console.error("Create checkout session error:", error);
      res.status(500).json({
        message: "Failed to create checkout session",
      });
    }
  },
);

if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

export {
  app,
  client,
  db,
  user,
  menuItems,
  orders,
  transactions,
  verifyToken,
  checkNotBlocked,
  requireRole,
};
export default app;
