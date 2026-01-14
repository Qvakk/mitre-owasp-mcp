import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { SSEServerTransport } from "@modelcontextprotocol/sdk/server/sse.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { 
  ListToolsRequestSchema, 
  CallToolRequestSchema
} from "@modelcontextprotocol/sdk/types.js";
import express from "express";
import rateLimit from "express-rate-limit";
import fetch from "node-fetch";
import { z } from "zod";
import yaml from "js-yaml";
import * as cheerio from "cheerio";
import { parse } from "csv-parse/sync";
import * as fs from "fs";
import * as path from "path";

// Configuration
const CONFIG = {
  CSV_PATH: process.env.SECURITY_SOURCES_CSV || path.join(process.cwd(), 'security-sources.csv'),
  FETCH_TIMEOUT: parseInt(process.env.FETCH_TIMEOUT || '30000', 10),
  MAX_SCRAPE_CHARS: parseInt(process.env.MAX_SCRAPE_CHARS || '50000', 10),
  PORT: parseInt(process.env.MCP_PORT || '8080', 10),
};

// Typed Error for better handling
class SecurityError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SecurityError';
  }
}

// Fetch helper with timeout
async function fetchWithTimeout(url: string, options: any = {}) {
  const controller = new AbortController();
  const id = setTimeout(() => controller.abort(), CONFIG.FETCH_TIMEOUT);
  
  try {
    const response = await fetch(url, {
      ...options,
      signal: controller.signal as any
    });
    return response;
  } finally {
    clearTimeout(id);
  }
}

// In-memory data stores
let mitreData: {
  enterprise: MitreTechnique[];
  mobile: MitreTechnique[];
  ics: MitreTechnique[];
  atlas: AtlasTechnique[];
} = {
  enterprise: [],
  mobile: [],
  ics: [],
  atlas: []
};

let owaspData: OwaspVulnerability[] = [];
let customSources: CustomSource[] = [];

// Search constants
const STOP_WORDS = new Set(['what', 'how', 'can', 'should', 'i', 'my', 'the', 'a', 'an', 'is', 'are', 'about', 'with', 'from', 'to', 'for', 'of', 'in', 'on', 'at', 'by']);
const SYNONYMS: Record<string, string[]> = {
  'steal': ['extract', 'exfiltrate', 'theft', 'copy'],
  'attack': ['exploit', 'compromise', 'breach'],
  'model': ['ai', 'ml', 'neural', 'llm'],
  'data': ['dataset', 'training'],
  'hack': ['exploit', 'compromise', 'attack'],
  'protect': ['defense', 'mitigation', 'secure'],
  'bypass': ['evade', 'jailbreak', 'circumvent'],
  'inject': ['injection', 'poisoning', 'manipulate']
};

// MITRE ATT&CK STIX2 data structures
interface StixObject {
  type: string;
  id: string;
  created: string;
  modified: string;
  name?: string;
  description?: string;
  kill_chain_phases?: Array<{
    kill_chain_name: string;
    phase_name: string;
  }>;
  external_references?: Array<{
    source_name: string;
    external_id?: string;
    url?: string;
    description?: string;
  }>;
  x_mitre_id?: string;
  x_mitre_platforms?: string[];
  x_mitre_tactics?: string[];
  x_mitre_data_sources?: string[];
  x_mitre_is_subtechnique?: boolean;
}

interface MitreTechnique extends StixObject {
  framework: 'enterprise' | 'mobile' | 'ics';
}

// MITRE ATLAS data structures
interface AtlasTechnique {
  id: string;
  name: string;
  description?: string;
  tactics?: string[];
  subtechniques?: Array<{
    id: string;
    name: string;
    description?: string;
  }>;
  mitigations?: string[];
  case_studies?: string[];
  framework: 'atlas';
}

// OWASP data structures
interface OwaspVulnerability {
  id: string;
  name: string;
  description: string;
  category: string;
  url: string;
  content: string;
  framework: 'owasp';
}

// Custom source from CSV
interface CustomSource {
  id: string;
  name: string;
  url: string;
  type: 'webpage' | 'pdf' | 'json' | 'yaml';
  category: string;
  content?: string;
}

// Sync MITRE ATT&CK data from CSV sources
async function syncMitreAttack(sources: CustomSource[]): Promise<void> {
  try {
    console.error("Syncing MITRE ATT&CK frameworks from CSV...");
    
    const mitreJsonSources = sources.filter(s => 
      s.id.startsWith('mitre-') && s.type === 'json'
    );

    for (const source of mitreJsonSources) {
      const framework = source.id.replace('mitre-', '') as 'enterprise' | 'mobile' | 'ics';
      console.error(`Fetching ${framework} framework from ${source.url}...`);
      
      const response = await fetchWithTimeout(source.url);
      if (!response.ok) {
        console.error(`Failed to fetch ${framework}: ${response.statusText}`);
        continue; // Don't crash the whole server if one framework fails
      }
      
      const stixData = await response.json() as { objects: StixObject[] };
      const techniques = stixData.objects.filter(obj => {
        if (obj.type !== "attack-pattern") return false;
        
        const mitreRef = obj.external_references?.find(ref => 
          ref.source_name === "mitre-attack" && ref.external_id?.startsWith("T")
        );
        
        return !!mitreRef;
      });
      
      // Add technique ID and framework for easier querying
      const processed = techniques.map(technique => ({
        ...technique,
        x_mitre_id: technique.external_references?.find(ref => 
          ref.source_name === "mitre-attack" && ref.external_id?.startsWith("T")
        )?.external_id,
        framework: framework
      })) as MitreTechnique[];
      
      mitreData[framework] = processed;
      console.error(`Synced ${processed.length} ${framework} techniques`);
    }
    
    console.error(`MITRE ATT&CK sync complete`);
  } catch (error) {
    console.error("Error syncing MITRE ATT&CK data:", error);
    throw error;
  }
}

// Sync MITRE ATLAS data from CSV sources
async function syncMitreAtlas(sources: CustomSource[]): Promise<void> {
  try {
    console.error("Syncing MITRE ATLAS framework from CSV...");
    
    const atlasYamlSources = sources.filter(s => 
      s.id.startsWith('mitre-atlas-') && s.type === 'yaml'
    );
    
    if (atlasYamlSources.length < 2) {
      console.error("ATLAS sources not found in CSV, skipping...");
      return;
    }
    
    const techniquesSource = atlasYamlSources.find(s => s.id.includes('techniques'));
    const tacticsSource = atlasYamlSources.find(s => s.id.includes('tactics'));
    
    if (!techniquesSource || !tacticsSource) {
      console.warn("Missing ATLAS techniques or tactics source, skipping...");
      return;
    }
    
    const [techniquesRes, tacticsRes] = await Promise.all([
      fetchWithTimeout(techniquesSource.url),
      fetchWithTimeout(tacticsSource.url)
    ]);
    
    if (!techniquesRes.ok || !tacticsRes.ok) {
      console.error(`HTTP error fetching ATLAS data: ${techniquesRes.statusText} / ${tacticsRes.statusText}`);
      return;
    }
    
    const techniquesYaml = await techniquesRes.text();
    const tacticsYaml = await tacticsRes.text();
    
    const techniquesData = yaml.load(techniquesYaml) as any[];
    const tacticsData = yaml.load(tacticsYaml) as any[];
    
    // Build tactics lookup map
    const tacticsMap = new Map<string, string>();
    if (Array.isArray(tacticsData)) {
      for (const tactic of tacticsData) {
        if (tactic.id && tactic.name) {
          tacticsMap.set(tactic.id, tactic.name);
        }
      }
    }
    
    // Process techniques
    const techniques: AtlasTechnique[] = [];
    if (Array.isArray(techniquesData)) {
      for (const tech of techniquesData) {
        const tacticNames = tech.tactics?.map((tacticId: string) => 
          tacticsMap.get(tacticId) || tacticId
        ) || [];
        
        techniques.push({
          id: tech.id,
          name: tech.name,
          description: tech.description,
          tactics: tacticNames,
          subtechniques: tech.subtechniques || [],
          mitigations: tech.mitigations || [],
          case_studies: tech['case-studies'] || tech.case_studies || [],
          framework: 'atlas' as const
        });
      }
    }
    
    mitreData.atlas = techniques;
    console.error(`Synced ${techniques.length} ATLAS techniques`);
    console.error(`MITRE ATLAS sync complete`);
  } catch (error) {
    console.error("Error syncing MITRE ATLAS data:", error);
    // Don't throw - ATLAS is optional
  }
}

// Scrape webpage content
async function scrapeWebpage(url: string): Promise<string> {
  try {
    // Basic SSRF protection
    const parsedUrl = new URL(url);
    if (!['http:', 'https:'].includes(parsedUrl.protocol)) {
      throw new Error("Invalid protocol");
    }
    
    const blockedHosts = ['localhost', '127.0.0.1', '169.254.169.254'];
    if (blockedHosts.includes(parsedUrl.hostname)) {
      throw new SecurityError("Blocked host");
    }

    const response = await fetchWithTimeout(url);
    if (!response.ok) {
      throw new Error(`HTTP error! status: ${response.status}`);
    }
    
    const html = await response.text();
    const $ = cheerio.load(html);
    
    // Remove script, style, and nav elements
    $('script, style, nav, header, footer, iframe, noscript').remove();
    
    // Extract text from main content areas
    const text = $('body').text()
      .replace(/\s+/g, ' ')
      .trim()
      .substring(0, CONFIG.MAX_SCRAPE_CHARS);
    
    return text;
  } catch (error) {
    console.error(`Error scraping ${url}:`, error);
    return '';
  }
}

// Extract text from PDF
async function extractPdfText(url: string): Promise<string> {
  try {
    console.warn(`PDF extraction not yet implemented for ${url}. Skipping...`);
    return `[PDF content from ${url} - extraction pending]`;
  } catch (error) {
    console.error(`Error extracting PDF ${url}:`, error);
    return '';
  }
}

// Load and parse CSV sources
async function loadCustomSources(csvPath: string): Promise<CustomSource[]> {
  try {
    if (!fs.existsSync(csvPath)) {
      console.error(`CSV file not found: ${csvPath}`);
      return [];
    }
    
    const csvContent = fs.readFileSync(csvPath, 'utf-8');
    const records = parse(csvContent, {
      columns: true,
      skip_empty_lines: true,
      trim: true
    });
    
    return records.map((record: any) => ({
      id: record.id,
      name: record.name,
      url: record.url,
      type: record.type as 'webpage' | 'pdf',
      category: record.category
    }));
  } catch (error) {
    console.error(`Error loading CSV from ${csvPath}:`, error);
    return [];
  }
}

// Sync OWASP data from CSV sources (parallelized for faster startup)
async function syncOwaspData(sources: CustomSource[]): Promise<void> {
  try {
    console.error("Syncing OWASP data from CSV sources...");
    
    const owaspSources = sources.filter(s => 
      s.type === 'webpage' || s.type === 'pdf'
    );
    
    // Scrape all sources in parallel
    const scrapeResults = await Promise.all(
      owaspSources.map(async (source) => {
        console.error(`Scraping ${source.name}...`);
        
        let content = '';
        if (source.type === 'pdf') {
          content = await extractPdfText(source.url);
        } else {
          content = await scrapeWebpage(source.url);
        }
        
        console.error(`Scraped ${source.name} (${content.length} chars)`);
        
        return {
          id: source.id,
          name: source.name,
          description: content.substring(0, 500) + '...', // First 500 chars as description
          category: source.category,
          url: source.url,
          content: content,
          framework: 'owasp' as const
        };
      })
    );
    
    owaspData = scrapeResults;
    console.error(`OWASP sync complete - ${scrapeResults.length} sources loaded`);
  } catch (error) {
    console.error("Error syncing OWASP data:", error);
  }
}

// Search techniques across all frameworks
function searchTechniques(query: string, options: {
  frameworks?: string[];
  platforms?: string[];
  tactics?: string[];
  limit?: number;
} = {}): any[] {
  const limit = options.limit || 10;
  const frameworks = options.frameworks || ['enterprise', 'mobile', 'ics', 'atlas', 'owasp'];
  const queryLower = query.toLowerCase();
  
  let allTechniques: any[] = [];
  
  // Gather techniques from selected frameworks
  if (frameworks.includes('enterprise')) allTechniques.push(...mitreData.enterprise);
  if (frameworks.includes('mobile')) allTechniques.push(...mitreData.mobile);
  if (frameworks.includes('ics')) allTechniques.push(...mitreData.ics);
  if (frameworks.includes('atlas')) allTechniques.push(...mitreData.atlas);
  if (frameworks.includes('owasp')) allTechniques.push(...owaspData);
  
  // Extract meaningful keywords from natural language query
  const queryWords = queryLower.split(/\s+/).filter(word => 
    word.length > 2 && !STOP_WORDS.has(word)
  );
  
  // Expand query with synonyms
  const expandedWords = new Set(queryWords);
  queryWords.forEach(word => {
    Object.entries(SYNONYMS).forEach(([key, syns]) => {
      if (word.includes(key) || key.includes(word)) {
        syns.forEach(syn => expandedWords.add(syn));
      }
    });
  });
  
  // Score and filter techniques
  let results = allTechniques.map(tech => {
    const name = tech.name?.toLowerCase() || '';
    const desc = tech.description?.toLowerCase() || '';
    const content = tech.content?.toLowerCase() || '';
    const id = ('x_mitre_id' in tech ? tech.x_mitre_id : tech.id)?.toLowerCase() || '';
    const searchText = `${name} ${desc} ${id} ${content}`;
    
    let score = 0;
    
    // Exact phrase match (highest priority)
    if (searchText.includes(queryLower)) {
      score += 100;
    }
    
    // Name match (high priority)
    if (name.includes(queryLower)) {
      score += 80;
    }
    
    // Keyword matching with expanded synonyms
    Array.from(expandedWords).forEach(word => {
      if (name.includes(word)) score += 10;
      if (desc.includes(word)) score += 3;
    });
    
    return { ...tech, _score: score };
  }).filter(tech => tech._score > 0);
  
  // Filter by platforms if specified
  if (options.platforms && options.platforms.length > 0) {
    results = results.filter(tech => {
      if (!('x_mitre_platforms' in tech)) return false;
      const platforms = tech.x_mitre_platforms || [];
      return options.platforms!.some(p => 
        platforms.some((tp: string) => tp.toLowerCase().includes(p.toLowerCase()))
      );
    });
  }
  
  // Filter by tactics if specified
  if (options.tactics && options.tactics.length > 0) {
    results = results.filter(tech => {
      if ('x_mitre_tactics' in tech) {
        const tactics = tech.x_mitre_tactics || [];
        return options.tactics!.some(t => 
          tactics.some((tt: string) => tt.toLowerCase().includes(t.toLowerCase()))
        );
      } else if ('tactics' in tech) {
        const tactics = tech.tactics || [];
        return options.tactics!.some(t => 
          tactics.some((tt: string) => tt.toLowerCase().includes(t.toLowerCase()))
        );
      }
      return false;
    });
  }
  
  // Sort by relevance score
  results.sort((a, b) => b._score - a._score);
  
  // Remove score before returning and limit results
  return results.slice(0, limit).map(({ _score, ...tech }) => tech);
}

// Get technique by ID
function getTechniqueById(id: string): any | null {
  const allTechniques = [
    ...mitreData.enterprise,
    ...mitreData.mobile,
    ...mitreData.ics,
    ...mitreData.atlas,
    ...owaspData
  ];
  
  return allTechniques.find(tech => {
    if ('x_mitre_id' in tech) {
      return tech.x_mitre_id === id;
    } else {
      return tech.id === id;
    }
  }) || null;
}

// Initialize and start the MCP server
async function main() {
  try {
    // Load all sources from CSV
    const sources = await loadCustomSources(CONFIG.CSV_PATH);
    customSources = sources;
    
    // Sync all data from CSV sources
    // Using Promise.allSettled to ensure failure in one doesn't block others
    await Promise.allSettled([
      syncMitreAttack(sources),
      syncMitreAtlas(sources),
      syncOwaspData(sources)
    ]);
    
    // Create MCP server
    const server = new Server(
      {
        name: "mitre-owasp-mcp-server",
        version: "2.1.0",
      },
      {
        capabilities: {
          tools: {}
        }
      }
    );

    // Register MCP tools
    server.setRequestHandler(ListToolsRequestSchema, async () => ({
      tools: [
        {
          name: "search_techniques",
          description: "Search MITRE ATT&CK, ATLAS, and OWASP vulnerabilities by keyword, technique ID, or natural language query. Supports filtering by framework (enterprise, mobile, ics, atlas, owasp), platforms, and tactics.",
          inputSchema: {
            type: "object",
            properties: {
              query: {
                type: "string",
                description: "Search query (technique name, ID, or keywords)"
              },
              frameworks: {
                type: "array",
                items: { type: "string", enum: ["enterprise", "mobile", "ics", "atlas", "owasp"] },
                description: "Filter by frameworks (default: all)"
              },
              platforms: {
                type: "array",
                items: { type: "string" },
                description: "Filter by platforms (e.g., Windows, Linux, macOS, Android, iOS)"
              },
              tactics: {
                type: "array",
                items: { type: "string" },
                description: "Filter by tactics (e.g., initial-access, execution, persistence)"
              },
              limit: {
                type: "number",
                description: "Maximum number of results (default: 10)"
              }
            },
            required: ["query"]
          }
        },
        {
          name: "get_technique",
          description: "Get detailed information about a specific MITRE ATT&CK, ATLAS technique, or OWASP vulnerability by its ID (e.g., T1078, AML.T0000, owasp-a01)",
          inputSchema: {
            type: "object",
            properties: {
              techniqueId: {
                type: "string",
                description: "Technique ID (e.g., T1078 for MITRE, AML.T0000 for ATLAS, owasp-a01 for OWASP)"
              }
            },
            required: ["techniqueId"]
          }
        },
        {
          name: "list_frameworks",
          description: "List all available frameworks (MITRE ATT&CK, ATLAS, OWASP) with their statistics",
          inputSchema: {
            type: "object",
            properties: {}
          }
        },
        {
          name: "reload_owasp_sources",
          description: "Reload OWASP data from the CSV file and re-scrape all URLs",
          inputSchema: {
            type: "object",
            properties: {
              csvPath: {
                type: "string",
                description: "Path to CSV file (default: owasp-sources.csv)"
              }
            }
          }
        }
      ]
    }));

    // Handle tool calls
    server.setRequestHandler(CallToolRequestSchema, async (request) => {
      const { name, arguments: args } = request.params;

      try {
        switch (name) {
          case "search_techniques": {
            const schema = z.object({
              query: z.string(),
              frameworks: z.array(z.enum(["enterprise", "mobile", "ics", "atlas", "owasp"])).optional(),
              platforms: z.array(z.string()).optional(),
              tactics: z.array(z.string()).optional(),
              limit: z.number().optional()
            });
            const { query, frameworks, platforms, tactics, limit } = schema.parse(args);
            
            const results = searchTechniques(query, { frameworks, platforms, tactics, limit });
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify(results, null, 2)
              }]
            };
          }

          case "get_technique": {
            const schema = z.object({
              techniqueId: z.string()
            });
            const { techniqueId } = schema.parse(args);
            
            const technique = getTechniqueById(techniqueId);
            
            if (!technique) {
              return {
                content: [{
                  type: "text",
                  text: JSON.stringify({ error: `Technique ${techniqueId} not found` })
                }]
              };
            }
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify(technique, null, 2)
              }]
            };
          }

          case "list_frameworks": {
            const stats = {
              enterprise: {
                count: mitreData.enterprise.length,
                name: "MITRE ATT&CK Enterprise"
              },
              mobile: {
                count: mitreData.mobile.length,
                name: "MITRE ATT&CK Mobile"
              },
              ics: {
                count: mitreData.ics.length,
                name: "MITRE ATT&CK ICS"
              },
              atlas: {
                count: mitreData.atlas.length,
                name: "MITRE ATLAS (AI/ML Threats)"
              },
              owasp: {
                count: owaspData.length,
                name: "OWASP (Web Application Security)",
                sources: customSources.length
              }
            };
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify(stats, null, 2)
              }]
            };
          }

          case "reload_owasp_sources": {
            const schema = z.object({
              csvPath: z.string().optional()
            });
            const { csvPath } = schema.parse(args);
            
            let fullPath = path.join(process.cwd(), 'security-sources.csv');
            if (csvPath) {
              const resolvedPath = path.resolve(csvPath);
              if (!resolvedPath.startsWith(process.cwd())) {
                throw new Error("Security Error: CSV path must be within the server root directory");
              }
              fullPath = resolvedPath;
            }
            
            const sources = await loadCustomSources(fullPath);
            customSources = sources;
            
            await syncMitreAttack(sources);
            await syncMitreAtlas(sources);
            await syncOwaspData(sources);
            
            return {
              content: [{
                type: "text",
                text: JSON.stringify({ 
                  success: true, 
                  message: `Reloaded all sources: ${mitreData.enterprise.length + mitreData.mobile.length + mitreData.ics.length} MITRE + ${mitreData.atlas.length} ATLAS + ${owaspData.length} OWASP from ${fullPath}` 
                })
              }]
            };
          }

          default:
            throw new Error(`Unknown tool: ${name}`);
        }
      } catch (error) {
        return {
          content: [{
            type: "text",
            text: JSON.stringify({ error: String(error) })
          }],
          isError: true
        };
      }
    });

    // Start HTTP server with SSE transport
    const app = express();
    const transports = new Map<string, SSEServerTransport>();
    const httpTransports = new Map<string, StreamableHTTPServerTransport>();

    // Rate limiting middleware
    const limiter = rateLimit({
      windowMs: 60 * 1000, // 1 minute
      max: 100, // 100 requests per minute
      message: { error: 'Too many requests, please try again later.' }
    });
    app.use(limiter);
    app.use(express.json());

    // Health check endpoint for container orchestration
    app.get("/health", (req, res) => {
      res.json({
        status: 'healthy',
        frameworks: {
          enterprise: mitreData.enterprise.length,
          mobile: mitreData.mobile.length,
          ics: mitreData.ics.length,
          atlas: mitreData.atlas.length,
          owasp: owaspData.length
        }
      });
    });

    // Streamable HTTP transport (recommended)
    app.post("/mcp", async (req, res) => {
      console.error(`New HTTP request from ${req.ip}`);
      const transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: undefined, // stateless
      });
      
      res.on("close", () => {
        transport.close();
      });

      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    });

    // SSE transport (legacy compatibility)
    app.get("/sse", async (req, res) => {
      console.error(`New SSE connection from ${req.ip}`);
      const transport = new SSEServerTransport("/messages", res);
      const sessionId = transport.sessionId;
      transports.set(sessionId, transport);

      await server.connect(transport);

      res.on("close", () => {
        console.error(`SSE connection closed for session ${sessionId}`);
        transports.delete(sessionId);
      });
    });

    app.post("/messages", async (req, res) => {
      const sessionId = req.query.sessionId as string;
      const transport = transports.get(sessionId);

      if (transport) {
        await transport.handlePostMessage(req, res);
      } else {
        res.status(404).send("Session not found");
      }
    });

    app.listen(CONFIG.PORT, () => {
      console.error(`MITRE & OWASP MCP server running on port ${CONFIG.PORT}`);
      console.error(`HTTP endpoint: http://localhost:${CONFIG.PORT}/mcp`);
      console.error(`SSE endpoint: http://localhost:${CONFIG.PORT}/sse`);
    });

    // Graceful shutdown
    const shutdown = async () => {
      console.error("Shutting down gracefully...");
      await server.close();
      process.exit(0);
    };

    process.on('SIGINT', shutdown);
    process.on('SIGTERM', shutdown);

  } catch (error) {
    console.error("CRITICAL: Failed to start server:", error);
    process.exit(1);
  }
}

main();
