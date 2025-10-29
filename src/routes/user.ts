import { Hono } from "hono";
import { PrismaClient } from "@prisma/client/edge";
import { withAccelerate } from "@prisma/extension-accelerate";
import { sign } from "hono/jwt";
import bcrypt from "bcryptjs";
import {signupSchema,signinSchema} from '@monishsm/common';
export const userRouter = new Hono<{
  Bindings: {
    DATABASE_URL: string;
    JWT_SECRET: string;
  };
}>();

// ✅ SIGNUP
userRouter.post("/signup", async (c) => {
  const body = await c.req.json();
  const { success} = signupSchema.safeParse(body);
  if(!success)
  {
    c.status(411);
    return c.json({msg:'invalid inputs'})
  }
  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());

  try {
    // Hash password before saving
    const hashedPassword = await bcrypt.hash(body.password, 10);

    const user = await prisma.user.create({
      data: {
        name: body.name,
        email: body.email,
        password: hashedPassword,
      },
    });

    // Generate JWT
    const jwt = await sign({ id: user.id }, c.env.JWT_SECRET);
    return c.text(jwt);
  } catch (e) {
    console.error(e);
    c.status(411);
    return c.text("invalid");
  }
});

// ✅ SIGNIN
userRouter.post("/signin", async (c) => {
  const body = await c.req.json();
  const { success} = signinSchema.safeParse(body);
  if(!success)
  {
    c.status(411);
    return c.json({msg:'invalid inputs'})
  }
  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());

  try {
    // Step 1: Find user by email only
    const user = await prisma.user.findUnique({
      where: { email: body.email },
    });

    if (!user) {
      c.status(403);
      return c.json({ msg: "Invalid credentials" });
    }

    // Step 2: Compare hashed passwords
    const validPassword = await bcrypt.compare(body.password, user.password);
    if (!validPassword) {
      console.error("Invalid password attempt");
      c.status(403);
      return c.json({ msg: "Invalid credentials" });
    }

    // Step 3: Generate token
    const jwt = await sign({ id: user.id }, c.env.JWT_SECRET);
    return c.text(jwt);
  } catch (e) {
    console.error(e);
    c.status(411);
    return c.text("invalid");
  }
});
