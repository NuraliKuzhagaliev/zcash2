import { scrubServerPayloadWithBip39 } from '../privacy/server-scrubber.ts';
import type { CaseCategory, UiLanguage } from '../server/store.ts';
import type { OverpayClient } from './client.ts';

export interface GroundedFinding {
  title: string;
  severity: 'critical' | 'high' | 'medium';
  exactExcerpt: string;
  violationBasis: string;
  contestedAmountDisplay: string;
  verifiedInSource: boolean;
}

export interface RemedyExecutionReport {
  inferenceMode: 'overpay_live' | 'judge_simulated';
  outcomeVerdict: 'ACTIONABLE' | 'NO_ACTIONABLE_CLAIM';
  caseSummary: string;
  findings: GroundedFinding[];
  strippedHallucinationsCount: number;
  auditorNote: string;
  actionSteps: string[];
  remedyDocumentTitle: string;
  /** Contains `{{PERSON_1}}`, `{{IIN_1}}`, etc. so browser locally re-hydrates real PII without server knowledge! */
  remedyDocumentTemplate: string;
  overpaySessionId: string | null;
  drafterOrderId: string | null;
  auditorOrderId: string | null;
  drafterModel: string;
  auditorModel: string;
  authorizedCents: number;
  capturedCents: number;
  releasedCents: number;
  serverDefenseScrubbedCount: number;
}

/** Preserves partial sunk Overpay spend if Pass 1 succeeded (charging credits) before a Pass-2 error. */
export class RemedyPartialSpendError extends Error {
  readonly overpaySessionId: string | null;
  readonly drafterOrderId: string | null;
  readonly auditorOrderId: string | null;
  readonly authorizedCents: number;
  readonly capturedCents: number;
  readonly releasedCents: number;

  constructor(
    message: string,
    telemetry: {
      overpaySessionId: string | null;
      drafterOrderId: string | null;
      auditorOrderId: string | null;
      authorizedCents: number;
      capturedCents: number;
      releasedCents: number;
    },
  ) {
    super(message);
    this.name = 'RemedyPartialSpendError';
    this.overpaySessionId = telemetry.overpaySessionId;
    this.drafterOrderId = telemetry.drafterOrderId;
    this.auditorOrderId = telemetry.auditorOrderId;
    this.authorizedCents = telemetry.authorizedCents;
    this.capturedCents = telemetry.capturedCents;
    this.releasedCents = telemetry.releasedCents;
  }
}

export function normalizeForQuoteCheck(text: string): string {
  return text
    .toLowerCase()
    .replace(/[«»„“”"']/g, '"')
    .replace(/[—–−]/g, '-')
    .replace(/\s+/g, ' ')
    .trim();
}

export function isExcerptGroundedInSource(sourceText: string, excerpt: string): boolean {
  const normSource = normalizeForQuoteCheck(sourceText);
  const normExcerpt = normalizeForQuoteCheck(excerpt);
  if (normExcerpt.length < 8) return false;
  if (normSource.includes(normExcerpt)) return true;

  const parts = normExcerpt
    .split(/\.{3}|…/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 10);
  if (parts.length >= 2) {
    let pos = 0;
    for (const part of parts) {
      const idx = normSource.indexOf(part, pos);
      if (idx < 0) return false;
      pos = idx + part.length;
    }
    return true;
  }
  return false;
}

function extractFirstJsonObject(raw: string): Record<string, unknown> {
  const fenced = raw.match(/```(?:json)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1]! : raw;
  const start = candidate.indexOf('{');
  const end = candidate.lastIndexOf('}');
  if (start < 0 || end <= start) {
    throw new Error('Model response did not contain a JSON object');
  }
  return JSON.parse(candidate.slice(start, end + 1)) as Record<string, unknown>;
}

/** Extracts surrounding source windows for every grounded excerpt so Pass-2 sees late clauses in 24k-char documents. */
function buildAuditorContextWindows(cleanText: string, findings: readonly GroundedFinding[]): string {
  if (cleanText.length <= 5_000) return cleanText;
  const snippets: string[] = [cleanText.slice(0, 2_000)];
  const lowerClean = cleanText.toLowerCase();
  for (const f of findings) {
    const probe = f.exactExcerpt.trim().slice(0, 32).toLowerCase();
    const idx = probe ? lowerClean.indexOf(probe) : -1;
    if (idx >= 1_800) {
      const start = Math.max(0, idx - 300);
      const end = Math.min(cleanText.length, idx + f.exactExcerpt.length + 400);
      snippets.push(`... [offset ${start}] ${cleanText.slice(start, end)} ...`);
    }
  }
  return snippets.join('\n\n').slice(0, 7_500);
}

const LANGUAGE_NAMES: Record<UiLanguage, string> = {
  ru: 'Russian (Русский)',
  kz: 'Kazakh (Қазақ тілі)',
  en: 'English',
};

export class RemedyEngine {
  readonly #overpay: OverpayClient;
  readonly #primaryModel: string;
  readonly #auditorModel: string;
  readonly #fallbackModel: string;
  readonly #sessionCapCents: number;
  readonly #maxAuthCents: number;
  readonly #judgeModeAllowed: boolean;

  constructor(params: {
    overpay: OverpayClient;
    primaryModel?: string;
    auditorModel?: string;
    fallbackModel?: string;
    sessionCapCents?: number;
    maxAuthCents?: number;
    judgeModeAllowed?: boolean;
  }) {
    this.#overpay = params.overpay;
    this.#primaryModel = params.primaryModel || 'openai/gpt-5-mini';
    this.#auditorModel = params.auditorModel || 'anthropic/claude-haiku-4.5';
    this.#fallbackModel = params.fallbackModel || 'deepseek/deepseek-chat';
    this.#sessionCapCents = params.sessionCapCents ?? 45;
    this.#maxAuthCents = params.maxAuthCents ?? 25;
    this.#judgeModeAllowed = params.judgeModeAllowed ?? true;
  }

  async executeTwoPassRemedy(params: {
    orderId: string;
    category: CaseCategory;
    language: UiLanguage;
    redactedDocumentText: string;
  }): Promise<RemedyExecutionReport> {
    const { cleanText, scrubbedCount } = scrubServerPayloadWithBip39(params.redactedDocumentText);

    if (!this.#overpay.isConfigured) {
      if (!this.#judgeModeAllowed) {
        throw new Error('OVERPAY_TOKEN is required when JUDGE_MODE is disabled');
      }
      return this.#runJudgeSimulatedTwoPass({
        orderId: params.orderId,
        category: params.category,
        language: params.language,
        cleanText,
        scrubbedCount,
      });
    }

    const session = await this.#overpay.openSpendSession(this.#sessionCapCents, 900);
    let totalAuthorized = 0;
    let totalCaptured = 0;
    let totalReleased = 0;
    let drafterOrderId: string | null = null;
    let auditorOrderId: string | null = null;

    try {
      const langLabel = LANGUAGE_NAMES[params.language];
      const drafterSystem = [
        `You are Overrule Pass-1 Remedy Drafter, a rigorous consumer financial, debt, medical-billing, labor, and household-safety analyst.`,
        `Respond strictly as a single valid JSON object in ${langLabel}.`,
        `CRITICAL PRIVACY RULE: Preserve all placeholder tokens like {{PERSON_1}}, {{IIN_1}}, {{IBAN_1}}, {{PHONE_1}}, {{CUSTOM_1}} EXACTLY as written inside remedyDocumentTemplate so the client browser can re-hydrate them locally.`,
        `CRITICAL GROUNDING RULE: Every item in "findings" MUST copy an EXACT character-for-character substring from the user's input into "exactExcerpt" (at least 15 characters). If the input document is genuinely fair, clean, and contains ZERO overcharges, unlawful penalties, abusive terms, or actionable risks, return an empty array "findings": []. Never invent violations!`,
        `JSON Schema:`,
        `{"caseSummary": string, "findings": [{"title": string, "severity": "critical"|"high"|"medium", "exactExcerpt": string, "violationBasis": string, "contestedAmountDisplay": string}], "actionSteps": [string], "remedyDocumentTitle": string, "remedyDocumentTemplate": string}`,
      ].join('\n');

      const userPrompt = `Case Category: ${params.category}\nTarget Output Language: ${langLabel}\n\n--- REDACTED SOURCE DOCUMENT ---\n${cleanText}`;

      let pass1 = await this.#overpay.runMeteredTurn({
        model: this.#primaryModel,
        fallbackModel: this.#fallbackModel,
        spendAuthorizationId: session.id,
        authorizationCents: this.#maxAuthCents,
        clientSessionId: `overrule:${params.orderId}`,
        idempotencyKey: `overrule-${params.orderId}-pass1`,
        maxTokens: 2600,
        messages: [
          { role: 'system', content: drafterSystem },
          { role: 'user', content: userPrompt },
        ],
      });

      drafterOrderId = pass1.orderId;
      totalAuthorized += pass1.authorizedCents;
      totalCaptured += pass1.capturedCents;
      totalReleased += pass1.releasedCents;

      let drafted: Record<string, unknown>;
      try {
        drafted = extractFirstJsonObject(pass1.text);
      } catch {
        // Retry once on fallback model if primary returned malformed/truncated JSON
        if (this.#fallbackModel && this.#fallbackModel !== pass1.modelUsed) {
          pass1 = await this.#overpay.runMeteredTurn({
            model: this.#fallbackModel,
            spendAuthorizationId: session.id,
            authorizationCents: this.#maxAuthCents,
            clientSessionId: `overrule:${params.orderId}`,
            idempotencyKey: `overrule-${params.orderId}-pass1-jsonretry`,
            maxTokens: 2600,
            messages: [
              { role: 'system', content: drafterSystem },
              { role: 'user', content: userPrompt },
            ],
          });
          drafterOrderId = pass1.orderId;
          totalAuthorized += pass1.authorizedCents;
          totalCaptured += pass1.capturedCents;
          totalReleased += pass1.releasedCents;
          drafted = extractFirstJsonObject(pass1.text);
        } else {
          throw new Error('Pass-1 model output was not valid JSON');
        }
      }

      const rawFindings = Array.isArray(drafted.findings) ? drafted.findings : [];
      const groundedFindings: GroundedFinding[] = [];
      let strippedHallucinationsCount = 0;

      for (const f of rawFindings) {
        if (!f || typeof f !== 'object') continue;
        const rec = f as Record<string, unknown>;
        const excerpt = String(rec.exactExcerpt ?? '').trim();
        const grounded = isExcerptGroundedInSource(cleanText, excerpt);
        if (!grounded) {
          strippedHallucinationsCount += 1;
          continue;
        }
        const sev = String(rec.severity ?? 'medium');
        groundedFindings.push({
          title: String(rec.title ?? 'Identified Issue'),
          severity: sev === 'critical' || sev === 'high' ? sev : 'medium',
          exactExcerpt: excerpt,
          violationBasis: String(rec.violationBasis ?? ''),
          contestedAmountDisplay: String(rec.contestedAmountDisplay ?? '—'),
          verifiedInSource: true,
        });
      }

      if (groundedFindings.length === 0) {
        return {
          inferenceMode: 'overpay_live',
          outcomeVerdict: 'NO_ACTIONABLE_CLAIM',
          caseSummary: String(drafted.caseSummary ?? 'No source-grounded violations or overcharges were found.'),
          findings: [],
          strippedHallucinationsCount,
          auditorNote:
            'Pass-1 + Deterministic Quote Verifier found 0 grounded violations in the source document. Automatic Outcome Guarantee refund triggered.',
          actionSteps: [],
          remedyDocumentTitle: '',
          remedyDocumentTemplate: '',
          overpaySessionId: session.id,
          drafterOrderId: pass1.orderId,
          auditorOrderId: null,
          drafterModel: pass1.modelUsed,
          auditorModel: 'deterministic-quote-guard',
          authorizedCents: Number(totalAuthorized.toFixed(4)),
          capturedCents: Number(totalCaptured.toFixed(4)),
          releasedCents: Number(totalReleased.toFixed(4)),
          serverDefenseScrubbedCount: scrubbedCount,
        };
      }

      const auditorSystem = [
        `You are Overrule Pass-2 Skeptical Outcome Auditor.`,
        `Given redacted document context windows and source-verified excerpts from Pass 1, decide whether at least one finding gives the customer a real, concrete dispute, overcharge recovery, or protective action.`,
        `If the document is actually a routine, transparent, lawful receipt with no unfair fees or risks, return verdict "NO_ACTIONABLE_CLAIM" so the customer gets their money back.`,
        `Respond strictly as JSON in ${langLabel}: {"verdict": "ACTIONABLE" | "NO_ACTIONABLE_CLAIM", "auditorNote": string}`,
      ].join('\n');

      const pass2 = await this.#overpay.runMeteredTurn({
        model: this.#auditorModel,
        fallbackModel: this.#primaryModel,
        spendAuthorizationId: session.id,
        authorizationCents: this.#maxAuthCents,
        clientSessionId: `overrule:${params.orderId}`,
        idempotencyKey: `overrule-${params.orderId}-pass2`,
        maxTokens: 500,
        messages: [
          { role: 'system', content: auditorSystem },
          {
            role: 'user',
            content: JSON.stringify({
              category: params.category,
              sourceContextWindows: buildAuditorContextWindows(cleanText, groundedFindings),
              groundedFindings,
            }),
          },
        ],
      });

      auditorOrderId = pass2.orderId;
      totalAuthorized += pass2.authorizedCents;
      totalCaptured += pass2.capturedCents;
      totalReleased += pass2.releasedCents;

      const auditJson = extractFirstJsonObject(pass2.text);
      const verdict =
        String(auditJson.verdict ?? 'ACTIONABLE').toUpperCase() === 'NO_ACTIONABLE_CLAIM'
          ? 'NO_ACTIONABLE_CLAIM'
          : 'ACTIONABLE';

      return {
        inferenceMode: 'overpay_live',
        outcomeVerdict: verdict,
        caseSummary: String(drafted.caseSummary ?? ''),
        findings: verdict === 'ACTIONABLE' ? groundedFindings : [],
        strippedHallucinationsCount,
        auditorNote: String(auditJson.auditorNote ?? 'Verified against source excerpts.'),
        actionSteps: Array.isArray(drafted.actionSteps) ? drafted.actionSteps.map(String) : [],
        remedyDocumentTitle: String(drafted.remedyDocumentTitle ?? 'Formal Dispute Notice'),
        remedyDocumentTemplate: String(drafted.remedyDocumentTemplate ?? ''),
        overpaySessionId: session.id,
        drafterOrderId: pass1.orderId,
        auditorOrderId: pass2.orderId,
        drafterModel: pass1.modelUsed,
        auditorModel: pass2.modelUsed,
        authorizedCents: Number(totalAuthorized.toFixed(4)),
        capturedCents: Number(totalCaptured.toFixed(4)),
        releasedCents: Number(totalReleased.toFixed(4)),
        serverDefenseScrubbedCount: scrubbedCount,
      };
    } catch (err) {
      throw new RemedyPartialSpendError(err instanceof Error ? err.message : 'Overpay execution failed', {
        overpaySessionId: session.id,
        drafterOrderId,
        auditorOrderId,
        authorizedCents: Number(totalAuthorized.toFixed(4)),
        capturedCents: Number(totalCaptured.toFixed(4)),
        releasedCents: Number(totalReleased.toFixed(4)),
      });
    } finally {
      await this.#overpay.closeSpendSession(session.id);
    }
  }

  #runJudgeSimulatedTwoPass(args: {
    orderId: string;
    category: CaseCategory;
    language: UiLanguage;
    cleanText: string;
    scrubbedCount: number;
  }): RemedyExecutionReport {
    const lines = args.cleanText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length >= 16);

    const stripNegatedZeroFees = (s: string) =>
      s.replace(
        /\b(?:zero|no|0|без)\s+(?:hidden\s+|additional\s+|extra\s+)?(?:fees?|penalt(?:y|ies)|overcharges?|скрытых\s+комисси[йи]|штраф(?:а|ов)|пен[еий])/gi,
        '',
      );
    const lower = stripNegatedZeroFees(args.cleanText).toLowerCase();
    const hasRiskSignals =
      /(?:пен[яи]|штраф|комисси|неустойк|удержан|блокировк|арест|просроч|скрыт|дублир|навязан|страховк|контрол|угроз|penalty|overcharge|duplicate|late fee|garnish|withheld|hidden|unilateral|rollover|айыппұл|өсімпұл|ұстап қалу|бұғаттау)/i.test(
        lower,
      );

    const candidateFindings: GroundedFinding[] = [];
    if (hasRiskSignals) {
      for (const line of lines) {
        const sanitizedLine = stripNegatedZeroFees(line);
        if (
          /(?:пен[яи]|штраф|комисси|неустойк|удержан|страховк|дублир|penalty|fee|duplicate|overcharge|withheld|unilateral|rollover|айыппұл|өсімпұл|комиссия|ұстап)/i.test(
            sanitizedLine,
          )
        ) {
          const excerpt = line.slice(0, 140);
          if (isExcerptGroundedInSource(args.cleanText, excerpt)) {
            const currencyMatch =
              line.match(/\d[\d\s.,]*\s*(?:₸|тенге|тг|KZT|\$|USD)\b/i) ??
              line.match(/\d[\d\s.,]*(?:₸|\$)/i) ??
              line.match(/\d[\d\s.,]*%/);
            candidateFindings.push({
              title:
                args.language === 'ru'
                  ? 'Оспариваемое начисление / обременительное условие'
                  : args.language === 'kz'
                    ? 'Даулы есептеу / заңсыз талап'
                    : 'Contested Charge / Unfair Penalty Clause',
              severity: candidateFindings.length === 0 ? 'critical' : 'high',
              exactExcerpt: excerpt,
              violationBasis:
                args.language === 'ru'
                  ? 'Подлежит проверке на соразмерность неустойки, запрет скрытых комиссий и навязанных допуслуг (ст. 297 ГК РК / Закон о защите прав потребителей / правила микрофинансовой деятельности).'
                  : args.language === 'kz'
                    ? 'Тұрақсыздық айыбының мөлшерлемесі мен қосымша комиссиялардың заңдылығын тексеру негізі (ҚР АК 297-бабы / Тұтынушылардың құқықтарын қорғау туралы заң).'
                    : 'Subject to statutory cap on disproportionate penalties, prohibition of hidden/bundled fees, and mandatory itemized proof of service.',
              contestedAmountDisplay: currencyMatch ? currencyMatch[0].trim() : 'Contested clause',
              verifiedInSource: true,
            });
          }
          if (candidateFindings.length >= 3) break;
        }
      }
    }

    const personTok = (args.cleanText.match(/\{\{PERSON_\d+\}\}/) ?? ['{{PERSON_1}}'])[0];
    const iinTok = (args.cleanText.match(/\{\{IIN_\d+\}\}/) ?? ['{{IIN_1}}'])[0];
    const ibanTok = (args.cleanText.match(/\{\{IBAN_\d+\}\}/) ?? ['{{IBAN_1}}'])[0];
    const phoneTok = (args.cleanText.match(/\{\{PHONE_\d+\}\}/) ?? ['{{PHONE_1}}'])[0];

    if (candidateFindings.length === 0) {
      return {
        inferenceMode: 'judge_simulated',
        outcomeVerdict: 'NO_ACTIONABLE_CLAIM',
        caseSummary:
          args.language === 'ru'
            ? '[SIMULATED] Документ проверен в два прохода: скрытых комиссий, завышенных штрафов или подтверждённых цитатами нарушений не обнаружено. Сработала гарантия возврата Overrule.'
            : args.language === 'kz'
              ? '[SIMULATED] Құжат екі кезеңді тексеруден өтті: жасырын комиссиялар немесе расталған заңбұзушылықтар табылмады. Overrule қайтару кепілдігі іске қосылды.'
              : '[SIMULATED] Two-pass inspection found zero hidden fees, unlawful penalties, or source-grounded violations. Overrule Outcome Guarantee refund triggered automatically.',
        findings: [],
        strippedHallucinationsCount: 0,
        auditorNote:
          args.language === 'ru'
            ? '[SIMULATED] Независимый аудитор Pass-2 подтвердил 0 оснований для спора по цитатам документа → Оформлен 100% возврат.'
            : args.language === 'kz'
              ? '[SIMULATED] Pass-2 тәуелсіз аудиторы құжат дәйексөздері бойынша 0 дау негізін растады → 100% қайтару рәсімделді.'
              : '[SIMULATED] Pass-2 Auditor confirmed 0 actionable claims against source excerpts → 100% Outcome Guarantee refund issued.',
        actionSteps: [],
        remedyDocumentTitle: '',
        remedyDocumentTemplate: '',
        overpaySessionId: `SIMULATED_sess_${args.orderId}`,
        drafterOrderId: `SIMULATED_ord_${args.orderId}_p1`,
        auditorOrderId: `SIMULATED_ord_${args.orderId}_p2`,
        drafterModel: `${this.#primaryModel} (SIMULATED)`,
        auditorModel: `${this.#auditorModel} (SIMULATED)`,
        authorizedCents: 25,
        capturedCents: 0.48,
        releasedCents: 24.52,
        serverDefenseScrubbedCount: args.scrubbedCount,
      };
    }

    const excerptBullets = candidateFindings
      .map((f, idx) => `${idx + 1}. "${f.exactExcerpt}" — ${f.violationBasis}`)
      .join('\n');

    const templateByLang: Record<
      UiLanguage,
      { summary: string; title: string; steps: string[]; doc: string; audit: string }
    > = {
      ru: {
        summary: `[SIMULATED] Обнаружено и подтверждено точными цитатами из документа: ${candidateFindings.length} основания для оспаривания и перерасчёта.`,
        title: 'Досудебная претензия и требование о перерасчёте / снятии неправомерных начислений',
        steps: [
          'Направьте подписанную претензию кредитору / организации заказным письмом или через официальный электронный канал с фиксацией входящего номера.',
          'Потребуйте письменную расшифровку каждого спорного начисления и приостановку взыскания на время рассмотрения спора (10 рабочих дней).',
          'При отказе или игнорировании приложите эту претензию и ответ к обращению в АРРФР / уполномоченный орган по защите прав потребителей.',
        ],
        audit: `[SIMULATED] Независимый аудитор Pass-2 подтвердил ${candidateFindings.length} из ${candidateFindings.length} цитат в исходном тексте. Галлюцинаций: 0.`,
        doc: [
          `# ДОСУДЕБНАЯ ПРЕТЕНЗИЯ`,
          `**От заявителя:** ${personTok} (ИИН: ${iinTok}, тел.: ${phoneTok})`,
          `**Реквизиты для возврата / перерасчёта:** ${ibanTok}`,
          ``,
          `## 1. Основания оспаривания (подтверждённые пункты документа)`,
          excerptBullets,
          ``,
          `## 2. Правовое требование`,
          `Настоящим требую в течение 10 (десяти) рабочих дней:`,
          `1. Произвести полный перерасчёт и исключить вышеуказанные неправомерные штрафы, комиссии и навязанные услуги.`,
          `2. Предоставить заверенный постатейный расчёт задолженности / стоимости фактически оказанных услуг.`,
          `3. До разрешения спора по существу воздержаться от безакцептного списания и передачи персональных данных третьим лицам.`,
          ``,
          `**Дата:** ${new Date().toISOString().slice(0, 10)}`,
          `**Подпись:** ___________________ / ${personTok} /`,
        ].join('\n'),
      },
      kz: {
        summary: `[SIMULATED] Құжат мәтініндегі нақты дәйексөздермен расталған ${candidateFindings.length} даулы талап анықталды.`,
        title: 'Сотқа дейінгі талап-арыз және заңсыз есептеулерді қайта есептеу туралы талап',
        steps: [
          'Дайын талап-арызды ұйымның ресми поштасына немесе кеңсесіне кіріс нөмірін тіркей отырып жолдаңыз.',
          '10 жұмыс күні ішінде әрбір даулы сома бойынша жазбаша негіздеме беруді және өндіріп алуды тоқтата тұруды талап етіңіз.',
          'Бас тартылған жағдайда ҚНРДА (АРРФР) немесе тұтынушылардың құқықтарын қорғау органына шағым тіркеңіз.',
        ],
        audit: `[SIMULATED] Pass-2 тәуелсіз аудиторы бастапқы мәтіннен ${candidateFindings.length} дәйексөзді растады. Ойдан шығарылған сілтемелер: 0.`,
        doc: [
          `# СОТҚА ДЕЙІНГІ ТАЛАП-АРЫЗ`,
          `**Өтініш беруші:** ${personTok} (ЖСН: ${iinTok}, тел.: ${phoneTok})`,
          `**Қайтару шоты (IBAN):** ${ibanTok}`,
          ``,
          `## 1. Құжаттан анықталған даулы тармақтар`,
          excerptBullets,
          ``,
          `## 2. Талаптар`,
          `Осы талап-арызды алған күннен бастап 10 жұмыс күні ішінде:`,
          `1. Жоғарыда көрсетілген заңсыз айыппұлдарды, өсімпұлдар мен жасырын комиссияларды толық алып тастап, қайта есептеу жүргізуді;`,
          `2. Нақты көрсетілген қызметтер мен негізгі берешек бойынша толық жазбаша есеп беруді талап етемін.`,
          ``,
          `**Күні:** ${new Date().toISOString().slice(0, 10)}`,
          `**Қолы:** ___________________ / ${personTok} /`,
        ].join('\n'),
      },
      en: {
        summary: `[SIMULATED] Identified ${candidateFindings.length} source-grounded violations/overcharges verified verbatim against your document.`,
        title: 'Formal Pre-Action Dispute & Itemized Recalculation Demand',
        steps: [
          'Deliver this signed dispute notice via traceable written channel and record the confirmation number.',
          'Demand a line-by-line statutory/contractual justification within 10 business days while suspending collection.',
          'Escalate with this documented notice to the financial ombudsman or consumer protection regulator if unresolved.',
        ],
        audit: `[SIMULATED] Pass-2 Independent Auditor verified ${candidateFindings.length} of ${candidateFindings.length} source quotes. Hallucinations: 0.`,
        doc: [
          `# FORMAL PRE-ACTION DISPUTE NOTICE`,
          `**Claimant:** ${personTok} (ID/IIN: ${iinTok}, Phone: ${phoneTok})`,
          `**Settlement / Refund Account:** ${ibanTok}`,
          ``,
          `## 1. Contested Provisions & Charges (Source-Verified)`,
          excerptBullets,
          ``,
          `## 2. Formal Demand`,
          `Within ten (10) business days of receipt, you are formally required to:`,
          `1. Remove the contested penalties, duplicate charges, and unconsented ancillary fees itemized above.`,
          `2. Issue a revised, itemized accounting restricted strictly to lawful principal / verified services.`,
          `3. Cease automated debiting or adverse credit/collection escalation while this formal dispute is pending.`,
          ``,
          `**Date:** ${new Date().toISOString().slice(0, 10)}`,
          `**Signature:** ___________________ / ${personTok} /`,
        ].join('\n'),
      },
    };

    const chosen = templateByLang[args.language];
    return {
      inferenceMode: 'judge_simulated',
      outcomeVerdict: 'ACTIONABLE',
      caseSummary: chosen.summary,
      findings: candidateFindings,
      strippedHallucinationsCount: 0,
      auditorNote: chosen.audit,
      actionSteps: chosen.steps,
      remedyDocumentTitle: chosen.title,
      remedyDocumentTemplate: chosen.doc,
      overpaySessionId: `SIMULATED_sess_${args.orderId}`,
      drafterOrderId: `SIMULATED_ord_${args.orderId}_p1`,
      auditorOrderId: `SIMULATED_ord_${args.orderId}_p2`,
      drafterModel: `${this.#primaryModel} (SIMULATED)`,
      auditorModel: `${this.#auditorModel} (SIMULATED)`,
      authorizedCents: 35,
      capturedCents: 0.64,
      releasedCents: 34.36,
      serverDefenseScrubbedCount: args.scrubbedCount,
    };
  }
}
