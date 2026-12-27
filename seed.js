const { MongoClient } = require("mongodb");

const uri = process.env.MONGODB_URI;
const dbName = process.env.DB_NAME || "pizzahub";

if (!uri) {
  console.error("Error: MONGODB_URI is not set in this terminal session.");
  process.exit(1);
}

async function seed() {
  const client = new MongoClient(uri);
  try {
    await client.connect();
    const db = client.db(dbName);

    const usersCol = db.collection("user"); // Better Auth default collection
    const menuCol = db.collection("menuItems");
    const ordersCol = db.collection("orders");
    const txCol = db.collection("transactions");

    // 1. Grab existing vendor/customer IDs if you already signed up via the UI
    let vendor = await usersCol.findOne({ role: "vendor" });
    let customer = await usersCol.findOne({ role: "customer" });

    // Fallback fake users (sign up real vendor/customer accounts via UI for login testing)
    if (!vendor) {
      const res = await usersCol.insertOne({
        name: "Bella Napoli Kitchen",
        email: "vendor@pizzahub.test",
        image: "https://images.unsplash.com/photo-1555396273-367ea4eb4db5?w=400",
        role: "vendor",
        isBlocked: false,
        businessName: "Bella Napoli",
        subscriptionPlan: "premium",
        subscriptionExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
        createdAt: new Date(),
      });
      vendor = { _id: res.insertedId };
    }

    if (!customer) {
      const res = await usersCol.insertOne({
        name: "Alok Customer",
        email: "customer@pizzahub.test",
        image: "",
        role: "customer",
        isBlocked: false,
        createdAt: new Date(),
      });
      customer = { _id: res.insertedId };
    }

    const vendorId = vendor._id.toString();
    const customerId = customer._id.toString();

    // 2. Seed 8 Menu Items (7 approved across all 6 categories + 1 pending for Admin queue)
    const sampleItems = [
      {
        vendorId,
        itemName: "Margherita Classico",
        category: "Classic Pizzas",
        description: "Fresh mozzarella, San Marzano tomato sauce, and basil on hand-tossed dough.",
        price: 12.99,
        location: "Sylhet",
        images: ["https://images.unsplash.com/photo-1574071318508-1cdbab80d002?w=800"],
        status: "approved",
        createdAt: new Date(),
      },
      {
        vendorId,
        itemName: "Garden Veggie Supreme",
        category: "Vegetarian Pizzas",
        description: "Bell peppers, red onions, black olives, mushrooms, and sweet corn.",
        price: 14.5,
        location: "Dhaka",
        images: ["https://images.unsplash.com/photo-1511689660979-10d2b1aada49?w=800"],
        status: "approved",
        createdAt: new Date(),
      },
      {
        vendorId,
        itemName: "Smoky Meat Lovers",
        category: "Meat Lovers",
        description: "Loaded with pepperoni, beef sausage, grilled chicken, and smoky BBQ drizzle.",
        price: 17.99,
        location: "Sylhet",
        images: ["https://images.unsplash.com/photo-1628840042765-356cda07504e?w=800"],
        status: "approved",
        createdAt: new Date(),
      },
      {
        vendorId,
        itemName: "Truffle Mushroom Gourmet",
        category: "Specialty / Gourmet Pizzas",
        description: "Wild mushrooms, truffle oil, caramelized onions, and parmesan.",
        price: 19.5,
        location: "Chattogram",
        images: ["https://images.unsplash.com/photo-1513104890138-7c749659a591?w=800"],
        status: "approved",
        createdAt: new Date(),
      },
      {
        vendorId,
        itemName: "Garlic Cheese Bread",
        category: "Sides & Appetizers",
        description: "Crispy oven-baked breadsticks brushed with garlic butter and mozzarella.",
        price: 6.99,
        location: "Dhaka",
        images: ["https://images.unsplash.com/photo-1573140247632-f8fd74997d5c?w=800"],
        status: "approved",
        createdAt: new Date(),
      },
      {
        vendorId,
        itemName: "Chilled Classic Cola",
        category: "Beverages & Desserts",
        description: "Refreshing ice-cold soft drink (500ml).",
        price: 2.99,
        location: "Sylhet",
        images: ["https://images.unsplash.com/photo-1622483767028-3f66f32aef97?w=800"],
        status: "approved",
        createdAt: new Date(),
      },
      {
        vendorId,
        itemName: "Pepperoni Feast",
        category: "Classic Pizzas",
        description: "Double layer of crispy pepperoni with extra melted cheese.",
        price: 15.99,
        location: "Dhaka",
        images: ["https://images.unsplash.com/photo-1534308983496-4fabb1a015ee?w=800"],
        status: "approved",
        createdAt: new Date(),
      },
      {
        vendorId,
        itemName: "BBQ Chicken Special (Pending)",
        category: "Meat Lovers",
        description: "Test item for Admin approval queue.",
        price: 16.5,
        location: "Moulvibazar",
        images: ["https://images.unsplash.com/photo-1565299624946-b28f40a0ae38?w=800"],
        status: "pending",
        createdAt: new Date(),
      },
    ];

    const menuRes = await menuCol.insertMany(sampleItems);
    const firstItemId = menuRes.insertedIds[0].toString();

    // 3. Seed Sample Orders
    await ordersCol.insertMany([
      {
        itemId: firstItemId,
        vendorId,
        customerId,
        deliveryDate: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString().split("T")[0],
        deliveryAddress: "123 Station Road, Moulvibazar",
        message: "Extra chili flakes please.",
        status: "pending",
        createdAt: new Date(),
      },
      {
        itemId: firstItemId,
        vendorId,
        customerId,
        deliveryDate: new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString().split("T")[0],
        deliveryAddress: "45 Zindabazar, Sylhet",
        message: "Ring the bell on arrival.",
        status: "accepted",
        createdAt: new Date(),
      },
    ]);

    // 4. Seed Sample Transaction (for Admin Transactions table)
    await txCol.insertOne({
      vendorId,
      plan: "premium",
      amount: 29.0,
      currency: "usd",
      stripeSessionId: "cs_test_seed_123456789",
      stripeSubscriptionId: "sub_test_seed_987654321",
      status: "paid",
      createdAt: new Date(),
    });

    console.log("Seed completed successfully!");
  } catch (err) {
    console.error("Seed error:", err);
  } finally {
    await client.close();
  }
}

seed();