import type { ProviderId, TokenRequest, TokenResponse } from "@paranoiac/shared";

export interface Provider<Req extends TokenRequest = TokenRequest> {
  readonly id: ProviderId;
  mint(req: Req, env: Env): Promise<TokenResponse>;
}
