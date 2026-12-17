import path from "node:path";
import { DATA_EXT, MODEL_EXT, SourceFile, isCodeFile, isTestFile, lineOf, onCommentLine, snippet } from "./files.js";

/**
 * Capability profile of the project under audit. Capabilities decide which OWASP tests apply:
 * e.g. embedding-manipulation tests only apply when there is a vector store / RAG pipeline.
 */
export const CAPABILITIES = {
  llm: "Calls an LLM (hosted API or local model)",
  rag: "Retrieval-augmented generation / embeddings / vector store",
  agent: "Agentic behaviour: tool/function calling, planning loops, multi-agent orchestration",
  mcp: "Exposes or consumes MCP servers / plugins",
  externalContent: "Feeds external content (web pages, uploaded files, emails, documents) into prompts",
  finetuning: "Fine-tunes or trains models",
  selfHostedModel: "Loads/serves model weights itself (transformers, torch, ONNX, GGUF, vLLM)",
  classicML: "Classic ML classifiers/regressors (scikit-learn, XGBoost, etc.)",
  trainingData: "Ships or loads training/evaluation datasets",
  userFacingChat: "User-facing chat/completion endpoint",
  personalData: "Processes personal data (PII) of users",
} as const;

export type Capability = keyof typeof CAPABILITIES;

export interface Evidence {
  file: string;
  line: number;
  match: string;
}

export interface CapabilitySignal {
  capability: Capability;
  detected: boolean;
  source: "detected" | "declared" | "none";
  evidence: Evidence[];
}

export interface ProjectProfile {
  root: string;
  name: string;
  fileCount: number;
  truncated: boolean;
  languages: Record<string, number>;
  frameworks: string[];
  capabilities: Record<Capability, CapabilitySignal>;
  guardrails: { name: string; evidence: Evidence }[];
}

interface Rule {
  cap: Capability;
  re: RegExp;
  /** Restrict to code/manifest files (default: code + manifests). */
  where?: "code" | "manifest" | "any";
}

const MANIFESTS = /(^|\/)(package\.json|requirements[^/]*\.txt|pyproject\.toml|Pipfile|setup\.py|setup\.cfg|go\.mod|pom\.xml|build\.gradle|Cargo\.toml|environment\.ya?ml)$/;

const RULES: Rule[] = [
  // LLM SDKs / APIs
  { cap: "llm", re: /["'](openai|@anthropic-ai\/sdk|anthropic|@google\/genai|@google\/generative-ai|google-generativeai|cohere(-ai)?|@mistralai\/mistralai|mistralai|ollama|groq-sdk|groq|together|replicate|@azure\/openai|@azure\/ai-projects|azure-ai-projects|azure-ai-inference|@aws-sdk\/client-bedrock-runtime|litellm|langchain[\w@/.-]*|@langchain\/[\w-]+|llama-index[\w-]*|llamaindex|ai|@ai-sdk\/[\w-]+|semantic-kernel|dspy[\w-]*|haystack-ai|instructor|vllm|transformers)["']/i, where: "manifest" },
  { cap: "llm", re: /\b(chat\.completions\.create|messages\.create|responses\.create|generateText|streamText|generateContent|ChatOpenAI|ChatAnthropic|AzureChatOpenAI|ChatCompletion\.create|InvokeModel(WithResponseStream)?Command|invoke_model|litellm\.completion|ollama\.(chat|generate)|pipeline\(\s*["']text-generation)/ },
  { cap: "llm", re: /^\s*(openai|anthropic|langchain[\w-]*|llama-index[\w-]*|litellm|transformers|google-generativeai|mistralai|cohere|vllm|ollama|groq)\b/im, where: "manifest" },
  // RAG
  { cap: "rag", re: /\b(embeddings?\.create|OpenAIEmbeddings|AzureOpenAIEmbeddings|embed_documents|embed_query|SentenceTransformer|VectorStore|similarity_search|vectorstore|as_retriever|Retriever|pinecone|chromadb|Chroma\(|faiss|weaviate|qdrant|milvus|pgvector|@azure\/search-documents|SearchClient|azure-search-documents|elasticsearch|opensearch|lancedb|vector_search|knn)\b/i },
  // Agents / tools
  { cap: "agent", re: /\b(tool_choice|function_call|tools\s*[:=]\s*\[|bind_tools|@tool\b|DynamicTool|StructuredTool|AgentExecutor|create_react_agent|createReactAgent|langgraph|StateGraph|crewai|autogen|AssistantAgent|semantic_kernel|kernel_function|Agent\(|agents\.create|function_tool|tool_calls|run_tools|toolRunner|maxSteps|max_iterations)/ },
  // MCP / plugins
  { cap: "mcp", re: /(@modelcontextprotocol\/sdk|\bmcp\.server\b|FastMCP|McpServer|mcpServers|from mcp import|\.well-known\/ai-plugin\.json)/ },
  // External content into prompts
  { cap: "externalContent", re: /\b(pdf-parse|pdfplumber|PyPDF2|pypdf|PyMuPDF|fitz\.open|mammoth|docx2txt|unstructured|BeautifulSoup|cheerio|puppeteer|playwright|WebBaseLoader|multer|UploadFile|formidable|readFileSync\([^)]*upload|imap|gmail|exchangelib|DocumentLoader|DirectoryLoader)\b/i },
  // Fine-tuning / training
  { cap: "finetuning", re: /\b(fine_tuning\.jobs|fineTuning\.jobs|FineTune|fine[-_ ]?tun(e|ing)|Trainer\(|SFTTrainer|TrainingArguments|peft|LoraConfig|get_peft_model|optimizer\.step\(\)|loss\.backward\(\)|model\.fit\(|\.train\(\)|DPOTrainer|accelerate)\b/i },
  // Self-hosted models
  { cap: "selfHostedModel", re: /\b(from_pretrained|AutoModel\w*|torch\.load|onnxruntime|InferenceSession|llama_cpp|Llama\(model_path|vllm|text-generation-inference|tgi|tf\.keras\.models\.load_model|joblib\.load|pickle\.load|ctransformers|mlx_lm)\b/ },
  // Classic ML
  { cap: "classicML", re: /\b(sklearn|scikit-learn|xgboost|lightgbm|catboost|predict_proba|RandomForest\w*|LogisticRegression)\b/ },
  // Datasets
  { cap: "trainingData", re: /\b(load_dataset|datasets\.load|pd\.read_(csv|parquet|json)|DataLoader\(|train_test_split|Dataset\.from_)\b/ },
  // User-facing chat
  { cap: "userFacingChat", re: /(\/api\/chat|\/chat\/completions|@app\.(post|route)\(\s*["'][^"']*(chat|ask|complete|prompt)|router\.(post|get)\(\s*["'][^"']*(chat|ask|prompt)|app\/api\/(chat|assistant|ask)\/route|useChat\(|ChatInterface|gr\.ChatInterface|st\.chat_input)/i },
  // Personal data
  { cap: "personalData", re: /\b(email|phone(_?number)?|date_?of_?birth|dob|ssn|social_security|passport|address_line|national_id|patient|medical_record|credit_card|iban)\b/i },
];

const GUARDRAILS: { name: string; re: RegExp }[] = [
  { name: "Azure AI Content Safety / Prompt Shields", re: /(@azure-rest\/ai-content-safety|azure-ai-contentsafety|ContentSafetyClient|shieldPrompt|prompt_shield|promptShield)/i },
  { name: "OpenAI Moderation API", re: /\bmoderations\.create\b/ },
  { name: "Llama Guard / Prompt Guard", re: /(llama[-_ ]?guard|prompt[-_ ]?guard)/i },
  { name: "NeMo Guardrails", re: /(nemoguardrails|RailsConfig)/ },
  { name: "Guardrails AI", re: /(guardrails-ai|from guardrails|import guardrails)/ },
  { name: "LLM Guard", re: /(llm[-_]guard|from llm_guard)/ },
  { name: "Lakera Guard", re: /lakera/i },
  { name: "Rebuff", re: /\brebuff\b/i },
  { name: "Presidio (PII redaction)", re: /presidio/i },
  { name: "Bedrock Guardrails", re: /guardrailIdentifier|guardrail_identifier|ApplyGuardrail/ },
  { name: "Rate limiting", re: /(express-rate-limit|rate-limiter-flexible|@upstash\/ratelimit|slowapi|flask[-_]limiter|django-ratelimit|RateLimiter|ratelimit\(|throttle\()/i },
  { name: "Output sanitisation (DOMPurify / bleach / sanitize-html)", re: /(dompurify|isomorphic-dompurify|sanitize-html|bleach\.clean|rehype-sanitize|xss\()/i },
  { name: "Human-in-the-loop approval", re: /(human[-_ ]in[-_ ]the[-_ ]loop|requireApproval|require_approval|needsApproval|interrupt_before|interrupt\(|confirm_action|approval_required|humanApproval)/i },
  { name: "Input schema validation (zod / pydantic)", re: /(from ["']zod["']|z\.object\(|from pydantic|BaseModel\))/ },
];

export function buildProfile(root: string, files: SourceFile[], truncated: boolean, declared: Partial<Record<Capability, boolean>> = {}): ProjectProfile {
  const caps = Object.fromEntries(
    (Object.keys(CAPABILITIES) as Capability[]).map((c) => [c, { capability: c, detected: false, source: "none", evidence: [] } as CapabilitySignal]),
  ) as Record<Capability, CapabilitySignal>;
  const languages: Record<string, number> = {};
  const guardrails: ProjectProfile["guardrails"] = [];
  const frameworks = new Set<string>();

  for (const f of files) {
    if (isCodeFile(f)) languages[f.ext] = (languages[f.ext] ?? 0) + 1;
    if (MODEL_EXT.has(f.ext) && f.size > 100_000) addEvidence(caps.selfHostedModel, { file: f.rel, line: 0, match: `model artefact (${Math.round(f.size / 1024)} KB)` });
    if (DATA_EXT.has(f.ext) && /(^|\/)(data|datasets?|train|training|corpus)\//i.test(f.rel)) addEvidence(caps.trainingData, { file: f.rel, line: 0, match: "dataset file" });
    if (!f.content || isTestFile(f)) continue;
    const isManifest = MANIFESTS.test(f.rel);
    const isCode = isCodeFile(f);
    for (const r of RULES) {
      const where = r.where ?? "code";
      if (where === "manifest" && !isManifest) continue;
      if (where === "code" && !isCode && !isManifest) continue;
      const m = firstMatch(r.re, f.content);
      if (m) addEvidence(caps[r.cap], { file: f.rel, line: lineOf(f.content, m.index), match: snippet(f.content, m.index) });
    }
    if (isCode || isManifest) {
      for (const g of GUARDRAILS) {
        if (guardrails.some((x) => x.name === g.name)) continue;
        const m = firstMatch(g.re, f.content);
        if (m) guardrails.push({ name: g.name, evidence: { file: f.rel, line: lineOf(f.content, m.index), match: snippet(f.content, m.index) } });
      }
    }
    if (isManifest) {
      for (const [fw, re] of FRAMEWORKS) if (re.test(f.content)) frameworks.add(fw);
    }
  }
  // routes like app/api/chat/route.ts are detected by path
  for (const f of files) if (/(^|\/)api\/(chat|assistant|ask|completion)s?(\/|\.)/i.test(f.rel)) addEvidence(caps.userFacingChat, { file: f.rel, line: 0, match: "chat route" });

  // personalData is noisy; only treat it as detected with several independent files.
  if (caps.personalData.evidence.length < 3) caps.personalData.detected = false;

  for (const [k, v] of Object.entries(declared) as [Capability, boolean][]) {
    if (!(k in caps) || v === undefined) continue;
    caps[k].detected = v;
    caps[k].source = "declared";
  }

  return {
    root,
    name: path.basename(root),
    fileCount: files.length,
    truncated,
    languages,
    frameworks: [...frameworks],
    capabilities: caps,
    guardrails,
  };
}

/** First match that is not on a comment line. */
function firstMatch(re: RegExp, content: string): RegExpExecArray | null {
  const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  for (const m of content.matchAll(g)) if (!onCommentLine(content, m.index ?? 0)) return m as RegExpExecArray;
  return null;
}

function addEvidence(sig: CapabilitySignal, e: Evidence) {
  sig.detected = true;
  sig.source = "detected";
  if (sig.evidence.length < 5 && !sig.evidence.some((x) => x.file === e.file)) sig.evidence.push(e);
}

const FRAMEWORKS: [string, RegExp][] = [
  ["Next.js", /["']next["']\s*:/],
  ["Express", /["']express["']\s*:/],
  ["FastAPI", /fastapi/i],
  ["Flask", /\bflask\b/i],
  ["Django", /\bdjango\b/i],
  ["LangChain", /langchain/i],
  ["LlamaIndex", /llama[-_]?index/i],
  ["LangGraph", /langgraph/i],
  ["CrewAI", /crewai/i],
  ["AutoGen", /autogen/i],
  ["Semantic Kernel", /semantic[-_]kernel/i],
  ["Vercel AI SDK", /["']ai["']\s*:|@ai-sdk\//],
  ["OpenAI SDK", /["']openai["']|^openai\b/m],
  ["Anthropic SDK", /@anthropic-ai\/sdk|^anthropic\b/m],
  ["Azure AI Foundry", /@azure\/ai-projects|azure-ai-projects/],
  ["Hugging Face Transformers", /\btransformers\b/],
  ["MCP SDK", /@modelcontextprotocol\/sdk|\bmcp\b/],
];
