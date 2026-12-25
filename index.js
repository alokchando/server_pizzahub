import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient } from "mongodb";
import { betterAuth } from "better-auth";
import { mongodbAdapter } from "@better-auth/mongo-adapter";
import { toNodeHandler } from "better-auth/node";

const app = express();
const PORT = process.env.PORT || 3001;
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || "http://localhost:5173";
const BASE_URL = process.env.BETTER_AUTH_URL || `http://localhost:${PORT}`;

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

if (process.env.NODE_ENV !== "test") {
  app.listen(PORT, () => {
    console.log(`Server running on http://localhost:${PORT}`);
  });
}

export { app, client, db, user, menuItems, orders, transactions };
export default app;
