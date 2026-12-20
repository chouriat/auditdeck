import 'server-only';

import Anthropic from '@anthropic-ai/sdk';

import { env } from '../../env';

/**
 * AI assist provider interface (FR-82, PLAN 8.3).
 *
 * The service hands a provider a system prompt and a user prompt built by
 * `@auditdeck/core` from finding text only. Providers never receive evidence, ids or names.
 */
export interface AiDraftRequest {
  readonly system: string;
  readonly prompt: string;
}

export interface AiDraftResult {
  readonly text: string;
  /** Model that wrote the text, shown next to the "AI draft" label. */
  readonly model: string;
}

export interface AiTextProvider {
  readonly name: string;
  generate(request: AiDraftRequest): Promise<AiDraftResult>;
}

/** The provider declined or failed; the message is safe to show to the user. */
export class AiProviderError extends Error {
  constructor(
    message: string,
    public readonly reason: 'refused' | 'unavailable' | 'empty',
  ) {
    super(message);
    this.name = 'AiProviderError';
  }
}

export const DEFAULT_ANTHROPIC_MODEL = 'claude-opus-5-5';
const REQUEST_TIMEOUT_MS = 90_000;
const MAX_OUTPUT_TOKENS = 8_000;

export function createAnthropicProvider(options: {
  readonly apiKey: string;
  readonly model?: string;
}): AiTextProvider {
  const client = new Anthropic({
    apiKey: options.apiKey,
    timeout: REQUEST_TIMEOUT_MS,
    maxRetries: 2,
  });
  const model = options.model ?? DEFAULT_ANTHROPIC_MODEL;

  return {
    name: 'anthropic',
    async generate(request) {
      let response;
      try {
        response = await client.beta.messages.create({
          model,
          max_tokens: MAX_OUTPUT_TOKENS,
          system: request.system,
          messages: [{ role: 'user', content: request.prompt }],
          output_config: { effort: 'medium' },
          // If a safety classifier declines, the API retries on a suitable fallback model.
          betas: ['server-side-fallback-2026-07-01'],
          fallbacks: 'default',
        });
      } catch (error) {
        if (error instanceof Anthropic.APIError) {
          throw new AiProviderError(
            'The AI service could not draft this text right now. Try again in a few minutes.',
            'unavailable',
          );
        }
        throw error;
      }

      if (response.stop_reason === 'refusal') {
        throw new AiProviderError(
          'The AI service declined to draft this text. Write it yourself instead.',
          'refused',
        );
      }

      const text = response.content
        .flatMap((block) => (block.type === 'text' ? [block.text] : []))
        .join('\n')
        .trim();
      if (text.length === 0) {
        throw new AiProviderError('The AI service returned no text. Try again.', 'empty');
      }
      return { text, model: response.model };
    },
  };
}

let providerOverride: AiTextProvider | null | undefined;

/** Returns the configured provider, or null when the server has AI assist turned off. */
export function getAiProvider(): AiTextProvider | null {
  if (providerOverride !== undefined) {
    return providerOverride;
  }
  if (env.AI_PROVIDER === 'anthropic' && env.ANTHROPIC_API_KEY !== undefined) {
    return createAnthropicProvider({
      apiKey: env.ANTHROPIC_API_KEY,
      ...(env.AI_MODEL !== undefined ? { model: env.AI_MODEL } : {}),
    });
  }
  return null;
}

/** Tests swap in a fake provider (null = not configured, undefined = back to env). */
export function setAiProviderForTesting(provider: AiTextProvider | null | undefined): void {
  providerOverride = provider;
}
