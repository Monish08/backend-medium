import { Hono } from "hono";
import { Prisma, PrismaClient } from "@prisma/client/edge";
import { withAccelerate } from "@prisma/extension-accelerate";
import { decode, verify, sign } from "hono/jwt";
import { createPostSchema,updatePostSchema } from "@monishsm/common";
export const blogRouter = new Hono<{
  Bindings: {
    DATABASE_URL: string;
    JWT_SECRET: string;
  };
  Variables: {
    userId: string;
  };
}>();
blogRouter.use("/*", async (c, next) => {
  const authHeader = c.req.header("Authorization") || "";
  try {
    const user = (await verify(authHeader, c.env.JWT_SECRET)) as {
      id?: string;
    } | null;
    if (user && typeof user.id === "string") {
      c.set("userId", user.id);
      await next();
    } else {
      c.status(403);
      return c.json({ msg: "Unauthorized" });
    }
    
  } catch (error) {
      c.status(403);
      return c.json({ msg: "Unauthorized" });
  }
});

blogRouter.post("/", async (c) => {
  const body = await c.req.json();
  const { success} = createPostSchema.safeParse(body);
  if(!success)
  {
    c.status(411);
    return c.json({msg:'invalid inputs'})
  }
  const authorId = c.get("userId");
  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());

  const post = await prisma.post.create({
    data: {
      title: body.title,
      content: body.content,
      authorId: authorId,
    },
  });
  return c.json({
    id: post.id,
  });
});

blogRouter.put("/", async (c) => {
  const body = await c.req.json();
  const { success} = updatePostSchema.safeParse(body);
  if(!success)
  {
    c.status(411);
    return c.json({msg:'invalid inputs'})
  }
  const userId = c.get("userId"); // logged-in user's ID

  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());

  // Step 1: Check if the post belongs to this user
  const existingPost = await prisma.post.findUnique({
    where: { id: body.id },
  });

  if (!existingPost) {
    c.status(404);
    return c.json({ msg: "Post not found" });
  }

  if (existingPost.authorId !== userId) {
    c.status(403);
    return c.json({ msg: "Not authorized to edit this post" });
  }

  // Step 2: Update only if owner
  const updatedPost = await prisma.post.update({
    where: { id: body.id },
    data: {
      title: body.title,
      content: body.content,
    },
  });

  return c.json({
    id: updatedPost.id,
    msg: "Post updated successfully",
  });
});
blogRouter.get("/bulk", async (c) => {
  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());
  const posts = await prisma.post.findMany();
  return c.json({ posts });
});
blogRouter.get("/my-posts", async (c) => {
  const userId = c.get("userId");
  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());

  const posts = await prisma.post.findMany({
    where: { authorId: userId },
  });
  
  return c.json({ posts });
});

blogRouter.get("/:id", async (c) => {
  const id = c.req.param("id");
  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());
  try {
    const post = await prisma.post.findUnique({
      where: {
        id: id,
      },
    });
    return c.json({ post });
  } catch (error) {
    c.status(404);
    return c.json({
      msg: "Post not found",
    });
  }
});
blogRouter.delete("/:id", async (c) => {
  const id = c.req.param("id");
  const userId = c.get("userId"); // from JWT middleware
  
  const prisma = new PrismaClient({
    datasourceUrl: c.env.DATABASE_URL,
  }).$extends(withAccelerate());

  // Step 1: Check if post exists
  const post = await prisma.post.findUnique({
    where: { id: id },
  });

  if (!post) {
    c.status(404);
    return c.json({ msg: "Post not found" });
  }

  // Step 2: Verify ownership
  if (post.authorId !== userId) {
    c.status(403);
    return c.json({ msg: "Not authorized to delete this post" });
  }

  // Step 3: Delete post
  await prisma.post.delete({
    where: { id: id },
  });

  return c.json({ msg: "Post deleted successfully" });
});



