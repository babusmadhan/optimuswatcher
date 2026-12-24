import type { CloudAiProvider, SanitizedAiPayload } from "./index.js";

export interface OpenAiCompatibleConfig {
  endpointUrl: string;
  apiKey: string;
  model: string;
  timeoutMs?: number;
}

export class OpenAiCompatibleProvider implements CloudAiProvider {
  name = "openai_compatible";

  constructor(private config: OpenAiCompatibleConfig) {}

  async explain(systemPrompt: string, payload: SanitizedAiPayload): Promise<string> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeoutMs ?? 15000);

    try {
      const response = await fetch(this.config.endpointUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${this.config.apiKey}`
        },
        body: JSON.stringify({
          model: this.config.model,
          messages: [
            { role: "system", content: systemPrompt },
            { role: "user", content: JSON.stringify(payload) }
          ],
          temperature: 0.2
        }),
        signal: controller.signal
      });

      if (!response.ok) {
        throw new Error(`Cloud AI provider returned HTTP ${response.status}`);
      }

      const data = (await response.json()) as {
        choices?: Array<{ message?: { content?: string } }>;
      };
      return data.choices?.[0]?.message?.content ?? "";
    } finally {
      clearTimeout(timer);
    }
  }
}

