export type UserRole = 'Admin' | 'User';
export type RiskLevel = 'Low' | 'Medium' | 'High' | 'Critical';
export type QueryStatus = 'Allowed' | 'Blocked';

export type NavTab =
  | 'dashboard'
  | 'query'
  | 'history'
  | 'privacy'
  | 'alerts'
  | 'profile'
  | 'admin';

export interface AuthUser {
  id: number;
  fullName: string;
  email: string;
  branch?: string;
  role: UserRole;
  authProvider: string;
  isActive: boolean;
  emailVerified: boolean;
  avatarUrl: string;
  createdAt: string;
}

export interface AuthConfig {
  googleClientId: string | null;
  googleClientIdInvalid: boolean;
  hasAdminAccount: boolean;
  adminPasscodeConfigured: boolean;
  globalAdminPasscodeConfigured?: boolean;
  adminPasscodeInvalid?: boolean;
  emailResetConfigured?: boolean;
  branches?: string[];
  branchPasscodesConfigured?: Record<string, boolean>;
}

export interface BranchPasscodeStatus {
  branch: string;
  configured: boolean;
  updatedAt: string | null;
}

export interface DatabaseConnectionItem {
  id: number;
  name: string;
  engine: 'sqlite' | 'sqlite-memory' | 'tcp' | 'website';
  connectionTarget: string;
  branch: string;
  status: string;
  isActive: boolean;
  lastLatencyMs: number | null;
  lastTestedAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface DatabaseConnectionsResponse {
  active: {
    engine: string;
    target: string;
    sqliteVersion: string;
    journalMode: string;
    tableCount: number;
    fileSizeBytes: number;
    counts: {
      users: number;
      queries: number;
      auditLogs: number;
      employees: number;
      branchPasscodes: number;
    };
  };
  connections: DatabaseConnectionItem[];
  branches: string[];
}

export interface DpResult {
  noisyValue: number;
  unit: string;
  sensitivity: number;
  scaleB: number;
  epsilonUsed: number;
  cohortSizeNoisy: number;
  clampingBounds: [number, number] | null;
  mechanism: string;
}

export interface RelatedQueryComparison {
  comparedQueryId: number;
  comparedQueryText: string;
  lexicalSimilarity: number;
  structuralSimilarity: number;
  subsetOverlapScore: number;
  compositeSimilarity: number;
  differencingFlag: boolean;
}

export interface BudgetSnapshot {
  totalEpsilon: number;
  usedEpsilon: number;
  remainingEpsilon: number;
  consumptionPct?: number;
  maxQueryEpsilon?: number;
  updatedAt?: string;
}

export interface QuerySubmitResponse {
  queryId: number;
  dataset?: string;
  status: QueryStatus;
  operation?: string;
  attribute?: string;
  filters?: Record<string, string>;
  similarityScore: number;
  riskScore: number;
  riskLevel: RiskLevel;
  epsilonCost: number;
  blockReason: string | null;
  recommendedAction: string;
  relatedQueries: RelatedQueryComparison[];
  dpResult: DpResult | null;
  budget: BudgetSnapshot;
  executionMs: number;
}

export interface DatasetSchemaInfo {
  id: number | null;
  tableName: string;
  displayName: string;
  sourceType: 'builtin' | 'website' | 'paste' | string;
  sourceUrl: string | null;
  format: string;
  rowCount: number;
  attributes: Array<{
    name: string;
    label: string;
    unit: string;
    bounds: [number, number];
  }>;
  filters: Record<string, string[]>;
  presets: Array<{
    label: string;
    query: string;
    epsilonCost: number;
  }>;
  lastSyncedAt?: string | null;
}

export interface SchemaInfoResponse {
  approvedTable: string;
  operations: Array<'AVG' | 'COUNT' | 'SUM' | 'MIN' | 'MAX'>;
  attributes: Array<{
    name: string;
    label: string;
    unit: string;
    bounds: [number, number];
  }>;
  filters: Record<string, string[]>;
  presets: Array<{
    label: string;
    query: string;
    epsilonCost: number;
  }>;
  datasets?: DatasetSchemaInfo[];
}

export interface QueryHistoryItem {
  id: number;
  userId?: number;
  userEmail?: string;
  userName?: string;
  userBranch?: string;
  datasetName: string;
  queryText: string;
  operationType: string;
  targetAttribute: string;
  filters: Record<string, string>;
  status: QueryStatus;
  blockReason: string | null;
  similarityScore: number;
  riskScore: number;
  riskLevel: RiskLevel;
  epsilonCost: number;
  dpResult: DpResult | null;
  sensitiveResultRedacted?: boolean;
  recommendedAction: string;
  createdAt: string;
}

export interface QueryHistoryResponse {
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
  branches?: string[];
  users?: Array<{
    id: number;
    fullName: string;
    email: string;
    branch: string;
    role: UserRole;
  }>;
  items: QueryHistoryItem[];
}

export interface DashboardSummaryResponse {
  kpis: {
    totalQueries: number;
    allowedQueries: number;
    blockedQueries: number;
    avgRiskScore: number;
    peakRiskScore: number;
    totalEpsilon: number;
    usedEpsilon: number;
    remainingEpsilon: number;
    consumptionPct: number;
    unreadAlertCount: number;
  };
  charts: {
    dailyActivity: Array<{
      day: string;
      total: number;
      allowed: number;
      blocked: number;
      avgRisk: number;
    }>;
    riskTrends: Array<{
      id: number;
      riskScore: number;
      similarityScore: number;
      status: QueryStatus;
      createdAt: string;
    }>;
  };
  recentQueries: Array<{
    id: number;
    queryText: string;
    status: QueryStatus;
    riskLevel: RiskLevel;
    riskScore: number;
    similarityScore: number;
    epsilonCost: number;
    createdAt: string;
  }>;
  recentAlerts: LeakageAlertItem[];
}

export interface PrivacyBudgetTransaction {
  id: number;
  queryId: number | null;
  epsilonDelta: number;
  balanceBefore: number;
  balanceAfter: number;
  reason: string;
  createdAt: string;
  queryText: string | null;
}

export interface PrivacyBudgetResponse {
  budget: Required<BudgetSnapshot>;
  transactions: PrivacyBudgetTransaction[];
}

export interface LeakageAlertItem {
  id: number;
  queryId: number | null;
  alertType: string;
  severity: RiskLevel;
  description: string;
  recommendedAction: string;
  isRead: number;
  createdAt: string;
}

export interface AdminUserSummary {
  id: number;
  fullName: string;
  email: string;
  branch?: string;
  role: UserRole;
  authProvider: string;
  isActive: number;
  emailVerified: number;
  createdAt: string;
  totalEpsilon: number;
  usedEpsilon: number;
  queryCount: number;
  blockedCount: number;
}

export interface PasscodeResetRequestItem {
  id: number;
  userId: number;
  userEmail: string;
  userName: string;
  role: UserRole;
  reason: string | null;
  createdAt: string;
}

export interface EmailDispatchLogItem {
  id: number;
  recipientEmail: string;
  subject: string;
  provider: string;
  status: string;
  errorDetail: string | null;
  createdAt: string;
}

export interface AdminOverviewResponse {
  kpis: {
    totalUsers: number;
    activeUsers: number;
    totalQueries: number;
    allowedQueries: number;
    blockedQueries: number;
    detectedLeakageAttempts: number;
    totalEpsilonAllocated: number;
    totalEpsilonConsumed: number;
    securityAlertCount: number;
  };
  branches?: string[];
  smtpStatus?: {
    configured: boolean;
    host: string | null;
    port: number;
    fromAddress: string;
  };
  emailDispatchLogs?: EmailDispatchLogItem[];
  users: AdminUserSummary[];
  recentActivity: Array<{
    id: number;
    userEmail: string;
    userBranch?: string;
    datasetName: string;
    operationType: string;
    targetAttribute: string;
    status: QueryStatus;
    similarityScore: number;
    riskScore: number;
    riskLevel: RiskLevel;
    epsilonCost: number;
    blockReason: string | null;
    createdAt: string;
  }>;
  recentAlerts: Array<{
    id: number;
    userEmail: string;
    queryId: number | null;
    alertType: string;
    severity: RiskLevel;
    description: string;
    recommendedAction: string;
    createdAt: string;
  }>;
  passcodeRequests: PasscodeResetRequestItem[];
}

export interface AuditChainVerification {
  valid: boolean;
  totalRecords: number;
  verifiedRecords: number;
  brokenLogId: number | null;
  failureReason: string | null;
  checkedAt: string;
}

export interface AuditLogEntry {
  id: number;
  userId: number | null;
  userEmail: string | null;
  userName: string | null;
  queryId: number | null;
  action: string;
  timestamp: string;
  previousHash: string;
  currentHash: string;
  encryptedEnvelopePreview: string;
  summary: Record<string, unknown>;
}

export interface AdminUserDossierResponse {
  user: AuthUser & {
    updatedAt: string;
    activeSessions: number;
    lastActiveAt: string;
    lastIp: string | null;
  };
  kpis: {
    totalQueries: number;
    allowedQueries: number;
    blockedQueries: number;
    avgRiskScore: number;
    peakRiskScore: number;
    unreadAlertCount: number;
    totalAlertCount: number;
    datasetCount: number;
  };
  budget: Required<BudgetSnapshot>;
  budgetTransactions: PrivacyBudgetTransaction[];
  queries: Array<QueryHistoryItem & { cohortSize?: number }>;
  alerts: LeakageAlertItem[];
  datasets: Array<{
    id: number;
    tableName: string;
    displayName: string;
    sourceType: string;
    sourceUrl: string | null;
    format: string;
    rowCount: number;
    lastSyncedAt: string | null;
    createdAt: string;
  }>;
  auditLogs: AuditLogEntry[];
}
