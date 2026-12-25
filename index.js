import express from "express";
import cors from "cors";
import "dotenv/config";
import { MongoClient } from "mongodb";

const app = express();
const PORT = process.env.PORT || 3001;
const CLIENT_ORIGIN = process.env.CLIENT_ORIGIN || "http://localhost:5173";

// Middleware
app.use(
  cors({
    origin: CLIENT_ORIGIN,
    credentials: true,
  }),
);
app.use(express.json());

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
