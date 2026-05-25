import { z } from "zod";

/**
 * A token request is a discriminated union keyed by `provider`, so new
 * providers can be added without breaking existing ones. Today only the
 * Github App provider exists.
 */

export const githubAppTokenRequestSchema = z.object({
  provider: z.literal("github-app"),
  owner: z.string().min(1),
  repo: z.string().min(1),
});

export const tokenRequestSchema = z.discriminatedUnion("provider", [
  githubAppTokenRequestSchema,
]);

export const tokenResponseSchema = z.object({
  token: z.string(),
  expiresAt: z.string().datetime(),
});

export type GithubAppTokenRequest = z.infer<typeof githubAppTokenRequestSchema>;
export type TokenRequest = z.infer<typeof tokenRequestSchema>;
export type TokenResponse = z.infer<typeof tokenResponseSchema>;

export type ProviderId = TokenRequest["provider"];
