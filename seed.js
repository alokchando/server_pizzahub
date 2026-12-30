import "dotenv/config";
import { MongoClient } from "mongodb";
import { hashPassword } from "better-auth/crypto";

const uri = process.env.MONGODB_URI;
const dbName = process.env.DB_NAME || "pizzahub";

if (!uri) {
  console.error("Error: MONGODB_URI is not set in .env or terminal session.");
  process.exit(1);
}

const ADMIN_EMAIL = "admin@gmail.com";
const ADMIN_PASS = "12345678";

async function seed() {
  const client = new MongoClient(uri);
  try {
    await client.connect();
    const db = client.db(dbName);

    const usersCol = db.collection("user");
    const accountsCol = db.collection("account");
    const menuCol = db.collection("menuItems");
    const ordersCol = db.collection("orders");
    const txCol = db.collection("transactions");

    // 1. Seed or promote Admin user (with Better Auth credential account)
    let admin = await usersCol.findOne({ email: ADMIN_EMAIL });
    const now = new Date();

    if (!admin) {
      const adminRes = await usersCol.insertOne({
        name: "PizzaHub Admin",
        email: ADMIN_EMAIL,
        emailVerified: true,
        image: "",
        role: "admin",
        isBlocked: false,
        subscriptionPlan: "free",
        createdAt: now,
        updatedAt: now,
      });
      admin = { _id: adminRes.insertedId };
      console.log(`Created admin user: ${ADMIN_EMAIL}`);
    } else {
      await usersCol.updateOne(
        { _id: admin._id },
        { $set: { role: "admin", isBlocked: false, updatedAt: now } }
      );
      console.log(`Promoted existing user to admin: ${ADMIN_EMAIL}`);
    }

    const adminUserId = admin._id.toString();
    const hashedPassword = await hashPassword(ADMIN_PASS);
    const existingAdminAccount = await accountsCol.findOne({
      userId: adminUserId,
      providerId: "credential",
    });

    if (!existingAdminAccount) {
      await accountsCol.insertOne({
        accountId: adminUserId,
        providerId: "credential",
        userId: adminUserId,
        password: hashedPassword,
        createdAt: now,
        updatedAt: now,
      });
      console.log(`Linked password credential for ${ADMIN_EMAIL}`);
    } else {
      await accountsCol.updateOne(
        { _id: existingAdminAccount._id },
        { $set: { password: hashedPassword, updatedAt: now } }
      );
      console.log(`Updated password credential for ${ADMIN_EMAIL}`);
    }

    // 2. Grab existing vendor/customer IDs or create fallbacks
    let vendor = await usersCol.findOne({ role: "vendor" });
    let customer = await usersCol.findOne({ role: "customer" });

    if (!vendor) {
      const res = await usersCol.insertOne({
        name: "Bella Napoli Kitchen",
        email: "vendor@pizzahub.test",
        emailVerified: true,
        image: "https://images.unsplash.com/photo-1555396273-367ea4eb4db5?w=400",
        role: "vendor",
        isBlocked: false,
        businessName: "Bella Napoli",
        subscriptionPlan: "premium",
        subscriptionExpiresAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
        createdAt: now,
        updatedAt: now,
      });
      vendor = { _id: res.insertedId };
      console.log("Created fallback vendor user.");
    }

    if (!customer) {
      const res = await usersCol.insertOne({
        name: "Alok Customer",
        email: "customer@pizzahub.test",
        emailVerified: true,
        image: "",
        role: "customer",
        isBlocked: false,
        createdAt: now,
        updatedAt: now,
      });
      customer = { _id: res.insertedId };
      console.log("Created fallback customer user.");
    }

    const vendorId = vendor._id.toString();
    const customerId = customer._id.toString();

    // 3. Seed Menu Items (idempotent check by itemName)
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
        createdAt: now,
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
        createdAt: now,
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
        createdAt: now,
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
        createdAt: now,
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
        createdAt: now,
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
        createdAt: now,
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
        createdAt: now,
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
        createdAt: now,
      },
    ];

    let insertedMenu = 0;
    for (const item of sampleItems) {
      const exists = await menuCol.findOne({ itemName: item.itemName });
      if (!exists) {
        await menuCol.insertOne(item);
        insertedMenu++;
      }
    }
    console.log(`Menu items inserted: ${insertedMenu} (skipped ${sampleItems.length - insertedMenu} existing)`);

    const firstItem = await menuCol.findOne({ status: "approved" });
    const firstItemId = firstItem ? firstItem._id.toString() : "";

    // 4. Seed Sample Orders (only if orders collection is empty)
    const existingOrders = await ordersCol.countDocuments();
    if (existingOrders === 0 && firstItemId) {
      await ordersCol.insertMany([
        {
          itemId: firstItemId,
          vendorId,
          customerId,
          deliveryDate: new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString().split("T")[0],
          deliveryAddress: "123 Station Road, Moulvibazar",
          message: "Extra chili flakes please.",
          status: "pending",
          createdAt: now,
        },
        {
          itemId: firstItemId,
          vendorId,
          customerId,
          deliveryDate: new Date(Date.now() + 48 * 60 * 60 * 1000).toISOString().split("T")[0],
          deliveryAddress: "45 Zindabazar, Sylhet",
          message: "Ring the bell on arrival.",
          status: "accepted",
          createdAt: now,
        },
        {
          itemId: firstItemId,
          vendorId,
          customerId,
          deliveryDate: new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString().split("T")[0],
          deliveryAddress: "78 Banani, Dhaka",
          message: "Leave at the front desk.",
          status: "delivered",
          createdAt: now,
        },
      ]);
      console.log("Inserted 3 sample orders.");
    } else {
      console.log(`Skipped orders (${existingOrders} already exist).`);
    }

    // 5. Seed Sample Transaction (idempotent by stripeSessionId)
    const txSessionId = "cs_test_seed_123456789";
    const existingTx = await txCol.findOne({ stripeSessionId: txSessionId });
    if (!existingTx) {
      await txCol.insertOne({
        vendorId,
        plan: "premium",
        amount: 29.0,
        currency: "usd",
        stripeSessionId: txSessionId,
        stripeSubscriptionId: "sub_test_seed_987654321",
        status: "paid",
        createdAt: now,
      });
      console.log("Inserted sample transaction.");
    } else {
      console.log("Skipped sample transaction (already exists).");
    }

    console.log("\nSeed completed successfully!");
    console.log(`Admin login -> Email: ${ADMIN_EMAIL} | Password: ${ADMIN_PASS}`);
  } catch (err) {
    console.error("Seed error:", err);
  } finally {
    await client.close();
  }
}

seed();