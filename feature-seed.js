import "dotenv/config";
import { MongoClient } from "mongodb";

const uri = process.env.MONGODB_URI;
const dbName = process.env.DB_NAME || "pizzahub";

if (!uri) {
  console.error("Error: MONGODB_URI is missing in .env");
  process.exit(1);
}

async function seedFeatured() {
  const client = new MongoClient(uri);
  try {
    await client.connect();
    const db = client.db(dbName);
    const menuCol = db.collection("menuItems");
    const usersCol = db.collection("user");

    // 1. Mark 4 existing pizzas as featured
    const existingNames = [
      "Margherita Classico",
      "Smoky Meat Lovers",
      "Truffle Mushroom Gourmet",
      "Pepperoni Feast",
    ];

    const updateRes = await menuCol.updateMany(
      { itemName: { $in: existingNames } },
      { $set: { featured: true, status: "approved" } }
    );
    console.log(`Marked ${updateRes.modifiedCount} existing items as featured.`);

    // 2. Grab a vendorId for the new featured items
    const vendor = await usersCol.findOne({ role: "vendor" });
    const vendorId = vendor ? vendor._id.toString() : "";
    const now = new Date();

    // 3. Add 3 brand-new featured items (idempotent)
    const newFeatured = [
      {
        vendorId,
        itemName: "Four Cheese Volcano",
        category: "Specialty / Gourmet Pizzas",
        description: "Molten mozzarella, cheddar, parmesan, and gorgonzola with a crispy stuffed crust.",
        price: 18.99,
        location: "Sylhet",
        images: ["https://images.unsplash.com/photo-1513104890138-7c749659a591?w=800"],
        status: "approved",
        featured: true,
        createdAt: now,
      },
      {
        vendorId,
        itemName: "Spicy Peri-Peri Chicken",
        category: "Meat Lovers",
        description: "Flame-grilled peri-peri chicken, jalapeños, red onions, and smoky garlic drizzle.",
        price: 16.99,
        location: "Moulvibazar",
        images: ["https://images.unsplash.com/photo-1565299624946-b28f40a0ae38?w=800"],
        status: "approved",
        featured: true,
        createdAt: now,
      },
      {
        vendorId,
        itemName: "Mediterranean Pesto Veggie",
        category: "Vegetarian Pizzas",
        description: "Basil pesto base topped with roasted zucchini, cherry tomatoes, feta, and olives.",
        price: 15.5,
        location: "Dhaka",
        images: ["https://images.unsplash.com/photo-1574071318508-1cdbab80d002?w=800"],
        status: "approved",
        featured: true,
        createdAt: now,
      },
    ];

    let inserted = 0;
    for (const item of newFeatured) {
      const exists = await menuCol.findOne({ itemName: item.itemName });
      if (!exists) {
        await menuCol.insertOne(item);
        inserted++;
      }
    }

    console.log(`Inserted ${inserted} new featured items.`);
    console.log("Done! Refresh your homepage to see the featured section.");
  } catch (err) {
    console.error("Error:", err);
  } finally {
    await client.close();
  }
}

seedFeatured();