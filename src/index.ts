import { Hono } from 'hono'
import { cors } from "hono/cors"
import { userroutee } from './route/userroute'
import { blogrouter } from './route/blogeroute'

const app = new Hono()

app.use("*", cors({
  origin: "*",
  allowMethods: ["GET", "POST", "PUT", "DELETE", "OPTIONS"],
  allowHeaders: ["Content-Type", "Authorization"],
  exposeHeaders: ["Content-Length"],
  maxAge: 600,
}));

app.route("/post/api/v1/user", userroutee);
app.route("/post/api/v1/blog", blogrouter);

export default app