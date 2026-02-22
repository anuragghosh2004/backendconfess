import { Hono } from "hono";
import { PrismaClient } from '@prisma/client'
import { withAccelerate } from '@prisma/extension-accelerate'
import { env } from "hono/adapter";
import { sign } from "hono/jwt";
import { singnupschema, signinschema } from "@anuragghosh/radheradhe";

export const userroutee = new Hono<{ Variables: { prisma: any } }>();

// ── Prisma middleware ──────────────────────────────────────────────────────────
userroutee.use("/*", async (c, next) => {
    const { DATABASE_URL } = env<{ DATABASE_URL: string }>(c);

    const prisma = new PrismaClient({
        accelerateUrl: DATABASE_URL,
    }).$extends(withAccelerate());

    c.set("prisma", prisma);
    await next();
});

// ── POST /post/api/v1/user/signup ─────────────────────────────────────────────
userroutee.post("/signup", async (c) => {
    const { JWT_SECRET } = env<{ JWT_SECRET: string }>(c);
    const prisma = c.get("prisma");

    let body: unknown;
    try {
        body = await c.req.json();
    } catch {
        c.status(400);
        return c.json({ msg: "Invalid JSON body" });
    }

    const check = singnupschema.safeParse(body);
    if (!check.success) {
        c.status(411);
        return c.json({ msg: "Signup failed in zod validation", errors: check.error.flatten() });
    }

    const { email, name, password } = check.data;

    try {
        const user = await prisma.user.create({
            data: { email, name, password },
        });
        const token = await sign({ id: user.id }, JWT_SECRET);
        return c.json({ jwt: token });
    } catch (e: unknown) {
        const isPrismaError = e && typeof e === "object" && "code" in e;
        if (isPrismaError && (e as { code: string }).code === "P2002") {
            c.status(409);
            return c.json({ msg: "User with this email already exists" });
        }
        console.error("Signup error:", e);
        c.status(500);
        return c.json({ msg: "Internal server error", detail: String(e) });
    }
});

// ── POST /post/api/v1/user/signin ─────────────────────────────────────────────
userroutee.post("/signin", async (c) => {
    const { JWT_SECRET } = env<{ JWT_SECRET: string }>(c);
    const prisma = c.get("prisma");

    let body: unknown;
    try {
        body = await c.req.json();
    } catch {
        c.status(400);
        return c.json({ msg: "Invalid JSON body" });
    }

    const check = signinschema.safeParse(body);
    if (!check.success) {
        c.status(411);
        return c.json({ msg: "Signin failed in zod validation", errors: check.error.flatten() });
    }

    const { email, password } = check.data;

    try {
        const user = await prisma.user.findFirst({
            where: { email, password },
        });

        if (!user) {
            c.status(403);
            return c.json({ msg: "Invalid email or password" });
        }

        const jwt = await sign({ id: user.id }, JWT_SECRET);
        return c.json({ jwt });
    } catch (e: unknown) {
        console.error("Signin error:", e);
        c.status(500);
        return c.json({ msg: "Internal server error", detail: String(e) });
    }
});