// A second small service for the sample, in TypeScript: one key guards its routes, and each route calls out with others.
import express, { type NextFunction, type Request, type Response, Router } from "express";
import OpenAI from "openai";

const app = express();
const api = Router();
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
const { NIST_API_KEY, SERVICE_API_KEY: serviceKey } = process.env;

function requireKey(req: Request, res: Response, next: NextFunction) {
  if (req.get("x-api-key") !== serviceKey) return res.sendStatus(401);
  next();
}

api.get("/cves/:id", requireKey, async (req: Request, res: Response) => {
  const found = await fetch(`https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${req.params.id}`, { headers: { apiKey: NIST_API_KEY } });
  // The Python API (app/api.py) serves rag-api.internal.example: `--serves rag-api.internal.example=.` says so.
  const ours = await fetch(`https://rag-api.internal.example/cves/${req.params.id}`, { headers: { "x-api-key": serviceKey } });
  res.json({ nvd: await found.json(), ours: await ours.json() });
});

api.post("/summaries", requireKey, async (req: Request, res: Response) => {
  res.json(await openai.chat.completions.create({ model: "gpt", messages: req.body.messages }));
});

app.use("/v2", api);
app.listen(8080);
