// The environment of the TypeScript service, parsed once: each name the schema writes out is read.
import { Resend } from "resend";
import { z } from "zod";

export const env = z
  .object({
    SERVICE_API_KEY: z.string().min(1),
    RESEND_FROM: z.string().email(),
  })
  .parse(process.env);

export const mail = new Resend(); // given no key, it reads RESEND_API_KEY itself
