import handler from "vinext/server/fetch-handler";
import { applyVulnerabilityHtmlCachePolicy } from "./app/lib/ssrCachePolicy";

export interface WebExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
}

export { applyVulnerabilityHtmlCachePolicy };

export default {
  async fetch(
    request: Request,
    env: unknown,
    ctx: WebExecutionContext,
  ): Promise<Response> {
    const response = await (
      handler as {
        fetch(
          request: Request,
          env: unknown,
          ctx: WebExecutionContext,
        ): Promise<Response>;
      }
    ).fetch(request, env, ctx);
    return applyVulnerabilityHtmlCachePolicy(request, response);
  },
};
