import { Hono } from "hono";
import { PrismaClient } from '@prisma/client'
import { Pool } from 'pg'
import { PrismaPg } from '@prisma/adapter-pg'
import { env } from "hono/adapter"
import { verify } from "hono/jwt"
import { createBlogInput, updateBlogInput } from "@anuragghosh/radheradhe";

export const blogrouter = new Hono<{ Variables: { prisma: any; userid: string } }>();

// ── Auth middleware ────────────────────────────────────────────────────────────
blogrouter.use("/*", async (c, next) => {
    const { DATABASE_URL } = env<{ DATABASE_URL: string }>(c);
    const { JWT_SECRET } = env<{ JWT_SECRET: string }>(c);

    const auth = c.req.header("Authorization") || "";
    if (!auth) {
        c.status(401);
        return c.json({ msg: "Authorization not sent" });
    }

    const token = auth.split(" ")[1];
    if (!token) {
        c.status(401);
        return c.json({ msg: "Token missing" });
    }

    try {
        const verification = await verify(token, JWT_SECRET, "HS256") as { id: string };

        // IMPORTANT: PrismaClient must be instantiated per-request in Workers
        // datasourceUrl must be passed here — not via env() at module level
        const pool = new Pool({ connectionString: DATABASE_URL })
        const adapter = new PrismaPg(pool)
        const prisma = new PrismaClient({ adapter })

        c.set("prisma", prisma);
        c.set("userid", verification.id);
        await next();
    } catch {
        c.status(401);
        return c.json({ msg: "Unauthorized" });
    }
});

// ── POST /post/api/v1/blog  → create a post ───────────────────────────────────
// createBlogInput: { title: string, content: string }
blogrouter.post("/", async (c) => {
    const prisma = c.get("prisma");
    const userid = c.get("userid");

    let body: unknown;
    try {
        body = await c.req.json();
    } catch {
        c.status(400);
        return c.json({ msg: "Invalid JSON body" });
    }

    const check = createBlogInput.safeParse(body);
    if (!check.success) {
        c.status(411);
        return c.json({ msg: "Validation error", errors: check.error.flatten() });
    }

    const { title, content } = check.data;

    try {
        const blog = await prisma.post.create({
            data: { title, content, authorid: userid },
        });
        return c.json({ id: blog.id });
    } catch (e) {
        console.error("Create blog error:", e);
        c.status(500);
        return c.json({ msg: "Failed to create blog", detail: String(e) });
    }
});

// ── PUT /post/api/v1/blog  → update a post ────────────────────────────────────
// updateBlogInput: { title: string, content: string, authorid: string }
// `id` (post id) is read manually since it's not in the schema
blogrouter.put("/", async (c) => {
    const prisma = c.get("prisma");
    const userid = c.get("userid");

    let body: unknown;
    try {
        body = await c.req.json();
    } catch {
        c.status(400);
        return c.json({ msg: "Invalid JSON body" });
    }

    const id = (body as any)?.id as string | undefined;
    if (!id) {
        c.status(400);
        return c.json({ msg: "Post id is required" });
    }

    const check = updateBlogInput.safeParse(body);
    if (!check.success) {
        c.status(411);
        return c.json({ msg: "Validation error", errors: check.error.flatten() });
    }

    const { title, content, authorid } = check.data;

    if (authorid !== userid) {
        c.status(403);
        return c.json({ msg: "Only the owner can update this post" });
    }

    try {
        const blog = await prisma.post.update({
            where: { id },
            data: { title, content },
        });
        return c.json({ id: blog.id });
    } catch (e) {
        console.error("Update blog error:", e);
        c.status(500);
        return c.json({ msg: "Failed to update blog", detail: String(e) });
    }
});

// ── GET /post/api/v1/blog/bulk  → all posts ───────────────────────────────────
// Must be defined before /:id
blogrouter.get("/bulk", async (c) => {
    const prisma = c.get("prisma");

    try {
        const blogs = await prisma.post.findMany({
            select: {
                id: true,
                title: true,
                content: true,
                createdAt: true,
                author: { select: { name: true } },
            },
            orderBy: { createdAt: "desc" },
        });
        return c.json({ blogs });
    } catch (e) {
        console.error("Bulk fetch error:", e);
        c.status(500);
        return c.json({ msg: "Failed to fetch blogs", detail: String(e) });
    }
});

// ── GET /post/api/v1/blog/:id  → single post ─────────────────────────────────
blogrouter.get("/:id", async (c) => {
    const prisma = c.get("prisma");
    const userid = c.get("userid");
    const id = c.req.param("id");

    try {
        const post = await prisma.post.findUnique({
            where: { id },
            select: {
                title: true,
                content: true,
                createdAt: true,
                authorid: true,
                author: { select: { name: true } },
            },
        });

        if (!post) {
            return c.json({ msg: "Blog not found" }, 404);
        }

        const isOwner = post.authorid === userid;
        const { authorid: _, ...rest } = post;
        return c.json({ blog: { ...rest, isOwner } });
    } catch (e) {
        console.error("Get blog error:", e);
        return c.json({ msg: "Invalid blog id" }, 400);
    }
});

// ── DELETE /post/api/v1/blog/:id  → delete own post ──────────────────────────
blogrouter.delete("/:id", async (c) => {
    const prisma = c.get("prisma");
    const userid = c.get("userid");
    const id = c.req.param("id");

    let body: { password?: string } = {};
    try {
        body = await c.req.json();
    } catch {
        // no body is fine, handled below
    }

    const password = body?.password?.trim();
    if (!password) {
        c.status(400);
        return c.json({ msg: "Password is required to delete this post" });
    }

    try {
        const post = await prisma.post.findUnique({
            where: { id },
            select: { authorid: true },
        });

        if (!post) {
            return c.json({ msg: "Blog not found" }, 404);
        }

        if (post.authorid !== userid) {
            c.status(403);
            return c.json({ msg: "Only the owner can delete this post" });
        }

        const user = await prisma.user.findUnique({
            where: { id: userid },
            select: { password: true },
        });

        if (!user || user.password !== password) {
            c.status(401);
            return c.json({ msg: "Incorrect password" });
        }

        await prisma.post.delete({ where: { id } });
        return c.json({ msg: "Post deleted" });
    } catch (e) {
        console.error("Delete blog error:", e);
        c.status(500);
        return c.json({ msg: "Failed to delete blog", detail: String(e) });
    }
});