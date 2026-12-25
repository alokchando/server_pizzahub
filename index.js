import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient, ObjectId } from "mongodb";
import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { fromNodeHeaders, toNodeHandler } from "better-auth/node";
import { jwt } from "better-auth/plugins";
import { createRemoteJWKSet, jwtVerify } from "jose";

const app = express();
const PORT = process.env.PORT || 3001;
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || "http://localhost:5173";
const BASE_URL = (
  process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`
).replace(/\/+$/, "");

// Middleware
app.use(
  cors({
    origin: CLIENT_ORIGIN,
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
  trustedOrigins: [CLIENT_ORIGIN],
  database: mongodbAdapter(db),
  emailAndPassword: {
    enabled: true,
  },
  socialProviders: {
    google: {
      clientId: process.env.GOOGLE_CLIENT_ID,
      clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    },
  },
  plugins: [jwt()],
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

app.use(express.json());

// Health check
app.get("/", (req, res) => {
  res.status(200).json({
    status: "ok",
    message: "Server is running",
  });
});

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
    res.status(200).json(items);
  } catch (error) {
    console.error("Get menu error:", error);
    res.status(500).json({ message: "Failed to fetch menu items" });
  }
});

// GET /api/menu/:id — single menu item with vendor info
app.get("/api/menu/:id", async (req, res) => {
  try {
    const { id } = req.params;

    if (!OBJECT_ID_RE.test(id)) {
      return res.status(400).json({ message: "Invalid menu item ID" });
    }

    const item = await menuItems.findOne({ _id: new ObjectId(id) });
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
