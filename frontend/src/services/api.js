import axios from 'axios';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1';
const TOKEN_KEY = 'aegisai_access_token';

export const api = axios.create({
  baseURL: API_BASE,
  timeout: 60000,
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem(TOKEN_KEY);
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && !window.location.pathname.startsWith('/login')) {
      localStorage.removeItem(TOKEN_KEY);
      window.location.assign('/login');
    }
    return Promise.reject(error);
  }
);

export function getApiErrorMessage(err, fallback = 'Request failed. Please try again.') {
  const data = err?.response?.data;
  if (!data) return err?.message || fallback;
  if (typeof data.detail === 'string') return data.detail;
  if (Array.isArray(data.errors) && data.errors.length > 0) {
    return data.errors.map((e) => `${e.loc?.slice(-1)[0] || 'field'}: ${e.msg}`).join('; ');
  }
  return fallback;
}

export const tokenStorage = {
  get: () => localStorage.getItem(TOKEN_KEY),
  set: (t) => localStorage.setItem(TOKEN_KEY, t),
  clear: () => localStorage.removeItem(TOKEN_KEY),
};

// Convenience API helpers mapped strictly to backend FastAPI routes
export const AegisAPI = {
  health: () => api.get('/health'),
  llmStatus: () => api.get('/llm/status'),

  register: (payload) => api.post('/auth/register', payload),
  login: (payload) => api.post('/auth/login', payload),
  me: () => api.get('/auth/me'),

  dashboardStats: () => api.get('/dashboard/stats'),
  agentActivity: () => api.get('/agents/activity'),
  orchestrationGraph: () => api.get('/orchestration/graph'),

  analyzeNetwork: (payload) => api.post('/analyze/network', payload),
  analyzeUrl: (payload) => api.post('/analyze/url', payload),
  analyzeEmail: (payload) => api.post('/analyze/email', payload),
  analyzeMalware: (formData) =>
    api.post('/analyze/malware', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    }),
  analyzeUserBehavior: (payload) => api.post('/analyze/user-behavior', payload),
  runInvestigation: (payload) => api.post('/investigate', payload),

  listAlerts: (params) => api.get('/alerts', { params }),
  updateAlertStatus: (id, payload) => api.patch(`/alerts/${id}/status`, payload),
  modelsStatus: () => api.get('/models/status'),
  threatIntelStatus: () => api.get('/threat-intel/status'),
  enrichObservables: (payload) => api.post('/threat-intel/enrich', payload),
  analyzeNetworkBatchCsv: (formData, maxRows = 100) =>
    api.post(`/analyze/network/batch-csv?max_rows=${maxRows}`, formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    }),
  analyzeUbaBatchCsv: (formData) =>
    api.post('/analyze/user-behavior/batch-csv', formData, {
      headers: { 'Content-Type': 'multipart/form-data' },
    }),
  listIncidents: (params) => api.get('/incidents', { params }),
  getIncident: (id) => api.get(`/incidents/${id}`),
  updateIncidentStatus: (id, payload) => api.patch(`/incidents/${id}/status`, payload),
  regenerateAnalysis: (id) => api.post(`/incidents/${id}/regenerate-analysis`),

  createReport: (payload) => api.post('/reports', payload),
  listReports: (params) => api.get('/reports', { params }),
  downloadReportBlob: (reportId) =>
    api.get(`/reports/${reportId}/download`, { responseType: 'blob' }),

  listApprovals: (params) => api.get('/admin/approvals', { params }),
  approveAction: (id, payload) => api.post(`/admin/approvals/${id}/approve`, payload),
  rejectAction: (id, payload) => api.post(`/admin/approvals/${id}/reject`, payload),
  listUsers: (params) => api.get('/admin/users', { params }),
  updateUser: (id, payload) => api.patch(`/admin/users/${id}`, payload),
  listAuditLogs: (params) => api.get('/admin/audit-logs', { params }),
};
