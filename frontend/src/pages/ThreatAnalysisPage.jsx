import React, { useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertCircle,
  CheckCircle2,
  FileWarning,
  Globe,
  Layers,
  Mail,
  Network,
  Play,
  ShieldAlert,
  UserCheck,
} from 'lucide-react';
import { ModeBadge, SeverityBadge, StatusBadge } from '../components/Badges';
import { FindingResultCard } from '../components/FindingResultCard';
import { AegisAPI, getApiErrorMessage } from '../services/api';

const TABS = [
  { id: 'combined', label: 'Combined Investigation', icon: Layers },
  { id: 'network', label: 'Network Traffic', icon: Network },
  { id: 'url', label: 'Phishing URL', icon: Globe },
  { id: 'email', label: 'Suspicious Email', icon: Mail },
  { id: 'malware', label: 'Malware File (Static)', icon: FileWarning },
  { id: 'uba', label: 'User Behaviour', icon: UserCheck },
];

const INITIAL_NETWORK = {
  src_ip: '10.0.1.22',
  dst_ip: '203.0.113.99',
  src_port: 54321,
  dst_port: 4444,
  protocol: 'TCP',
  duration_seconds: 2.0,
  packets_sent: 1500,
  packets_received: 50,
  bytes_sent: 8000000,
  bytes_received: 120000,
  tcp_flags: 'SYN',
  connection_count_window: 80,
  failed_connections: 12,
  distinct_dst_ports: 18,
  account_id: 'jdoe',
  hostname: 'WKSTN-22',
};

const INITIAL_URL = {
  url: '',
  source_context: '',
  sender_email: '',
  account_id: '',
};

const INITIAL_EMAIL = {
  sender: '',
  reply_to: '',
  recipient: '',
  subject: '',
  body: '',
  attachments: '',
  account_id: '',
  auth_results: '',
};

const INITIAL_UBA = {
  account_id: 'jdoe',
  event_type: 'admin_privilege_change',
  timestamp: new Date().toISOString(),
  source_ip: '10.0.1.22',
  location: 'Unknown-External',
  device_id: 'NEW-DEV-9',
  hostname: 'WKSTN-22',
  success: false,
  privilege_level: 'admin',
  resource_accessed: 'finance/payroll_db_dump',
  bytes_transferred: 12000000,
  failed_attempts_last_hour: 7,
};

export function ThreatAnalysisPage() {
  const [activeTab, setActiveTab] = useState('combined');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [singleResult, setSingleResult] = useState(null);
  const [combinedResult, setCombinedResult] = useState(null);

  // Form states
  const [network, setNetwork] = useState(INITIAL_NETWORK);
  const [urlForm, setUrlForm] = useState(INITIAL_URL);
  const [emailForm, setEmailForm] = useState(INITIAL_EMAIL);
  const [malwareFile, setMalwareFile] = useState(null);
  const [malwareAccount, setMalwareAccount] = useState('');
  const [ubaForm, setUbaForm] = useState(INITIAL_UBA);

  // Combined investigation state
  const [combTitle, setCombTitle] = useState('Synthetic Multi-Vector Phishing-to-Exfil Demo');
  const [combAccount, setCombAccount] = useState('jdoe');
  const [combInclude, setCombInclude] = useState({
    email: true,
    network: true,
    uba: true,
    url: false,
  });
  const [batchResult, setBatchResult] = useState(null);

  const resetMessages = () => {
    setError('');
    setSingleResult(null);
    setCombinedResult(null);
    setBatchResult(null);
  };

  const handleBatchCsv = async (domain, fileObj) => {
    if (!fileObj) return;
    resetMessages();
    setLoading(true);
    try {
      const fd = new FormData();
      fd.append('file', fileObj);
      const res =
        domain === 'network'
          ? await AegisAPI.analyzeNetworkBatchCsv(fd, 100)
          : await AegisAPI.analyzeUbaBatchCsv(fd);
      setBatchResult({ domain, ...res.data });
    } catch (err) {
      setError(getApiErrorMessage(err, 'CSV batch ingestion failed.'));
    } finally {
      setLoading(false);
    }
  };

  const handleNetworkSubmit = async (e) => {
    e.preventDefault();
    resetMessages();
    setLoading(true);
    try {
      const payload = {
        ...network,
        src_port: Number(network.src_port),
        dst_port: Number(network.dst_port),
        duration_seconds: Number(network.duration_seconds),
        packets_sent: Number(network.packets_sent),
        packets_received: Number(network.packets_received),
        bytes_sent: Number(network.bytes_sent),
        bytes_received: Number(network.bytes_received),
        connection_count_window: Number(network.connection_count_window),
        failed_connections: Number(network.failed_connections),
        distinct_dst_ports: Number(network.distinct_dst_ports),
        timestamp: new Date().toISOString(),
      };
      const { data } = await AegisAPI.analyzeNetwork(payload);
      setSingleResult(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Network analysis failed.'));
    } finally {
      setLoading(false);
    }
  };

  const handleUrlSubmit = async (e) => {
    e.preventDefault();
    resetMessages();
    if (!urlForm.url.trim()) {
      setError('Please enter a URL to analyze passively.');
      return;
    }
    setLoading(true);
    try {
      const { data } = await AegisAPI.analyzeUrl({
        url: urlForm.url.trim(),
        source_context: urlForm.source_context || undefined,
        sender_email: urlForm.sender_email || undefined,
        account_id: urlForm.account_id || undefined,
        timestamp: new Date().toISOString(),
      });
      setSingleResult(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'URL analysis failed.'));
    } finally {
      setLoading(false);
    }
  };

  const handleEmailSubmit = async (e) => {
    e.preventDefault();
    resetMessages();
    setLoading(true);
    try {
      const attachments = emailForm.attachments
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      const headers = emailForm.auth_results
        ? { 'Authentication-Results': emailForm.auth_results }
        : {};
      const { data } = await AegisAPI.analyzeEmail({
        sender: emailForm.sender.trim(),
        reply_to: emailForm.reply_to.trim() || undefined,
        recipient: emailForm.recipient.trim() || undefined,
        subject: emailForm.subject,
        body: emailForm.body,
        attachments,
        headers,
        account_id: emailForm.account_id || undefined,
        timestamp: new Date().toISOString(),
      });
      setSingleResult(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Email analysis failed.'));
    } finally {
      setLoading(false);
    }
  };

  const handleMalwareSubmit = async (e) => {
    e.preventDefault();
    resetMessages();
    if (!malwareFile) {
      setError('Please select a file for safe static indicator analysis.');
      return;
    }
    setLoading(true);
    try {
      const formData = new FormData();
      formData.append('file', malwareFile);
      if (malwareAccount.trim()) formData.append('account_id', malwareAccount.trim());
      formData.append('timestamp', new Date().toISOString());
      const { data } = await AegisAPI.analyzeMalware(formData);
      setSingleResult(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'Static file analysis failed.'));
    } finally {
      setLoading(false);
    }
  };

  const handleUbaSubmit = async (e) => {
    e.preventDefault();
    resetMessages();
    setLoading(true);
    try {
      const { data } = await AegisAPI.analyzeUserBehavior({
        account_id: ubaForm.account_id.trim(),
        events: [
          {
            account_id: ubaForm.account_id.trim(),
            event_type: ubaForm.event_type,
            timestamp: ubaForm.timestamp || new Date().toISOString(),
            source_ip: ubaForm.source_ip || undefined,
            location: ubaForm.location || undefined,
            device_id: ubaForm.device_id || undefined,
            hostname: ubaForm.hostname || undefined,
            success: Boolean(ubaForm.success),
            privilege_level: ubaForm.privilege_level || 'standard',
            resource_accessed: ubaForm.resource_accessed || undefined,
            bytes_transferred: Number(ubaForm.bytes_transferred) || 0,
            failed_attempts_last_hour: Number(ubaForm.failed_attempts_last_hour) || 0,
          },
        ],
      });
      setSingleResult(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'User behaviour analysis failed.'));
    } finally {
      setLoading(false);
    }
  };

  const handleCombinedSubmit = async (e) => {
    e.preventDefault();
    resetMessages();
    if (!Object.values(combInclude).some(Boolean)) {
      setError('Select at least one domain to include in the LangGraph investigation.');
      return;
    }
    setLoading(true);
    try {
      const nowIso = new Date().toISOString();
      const payload = {
        title: combTitle.trim() || 'Multi-Source Investigation',
      };
      if (combInclude.email) {
        payload.email_input = {
          sender: emailForm.sender || 'helpdesk@corp-example.com',
          reply_to: emailForm.reply_to || 'collector@evil-check.xyz',
          recipient: emailForm.recipient || `${combAccount}@corp-example.com`,
          subject: emailForm.subject || 'URGENT: Account Suspended - Reset Password',
          body:
            emailForm.body ||
            'Verify your password immediately within 2 hours at http://192.0.2.5@login-verify.evil-check.xyz/auth',
          attachments: emailForm.attachments
            ? emailForm.attachments.split(',').map((s) => s.trim()).filter(Boolean)
            : ['invoice.docm'],
          headers: { 'Authentication-Results': 'spf=fail; dkim=fail' },
          account_id: combAccount,
          timestamp: nowIso,
        };
      }
      if (combInclude.url) {
        payload.url_input = {
          url: urlForm.url || 'http://192.0.2.5@login-verify.evil-check.xyz/auth',
          account_id: combAccount,
          timestamp: nowIso,
        };
      }
      if (combInclude.network) {
        payload.network_flow = {
          ...network,
          src_port: Number(network.src_port),
          dst_port: Number(network.dst_port),
          duration_seconds: Number(network.duration_seconds),
          packets_sent: Number(network.packets_sent),
          packets_received: Number(network.packets_received),
          bytes_sent: Number(network.bytes_sent),
          bytes_received: Number(network.bytes_received),
          connection_count_window: Number(network.connection_count_window),
          failed_connections: Number(network.failed_connections),
          distinct_dst_ports: Number(network.distinct_dst_ports),
          account_id: combAccount,
          timestamp: nowIso,
        };
      }
      if (combInclude.uba) {
        payload.user_behavior = {
          account_id: combAccount,
          events: [
            {
              ...ubaForm,
              account_id: combAccount,
              bytes_transferred: Number(ubaForm.bytes_transferred) || 0,
              failed_attempts_last_hour: Number(ubaForm.failed_attempts_last_hour) || 0,
              timestamp: nowIso,
            },
          ],
        };
      }
      const { data } = await AegisAPI.runInvestigation(payload);
      setCombinedResult(data);
    } catch (err) {
      setError(getApiErrorMessage(err, 'LangGraph investigation failed.'));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Threat Analysis Console</h1>
          <p className="page-subtitle">
            Submit single-domain telemetry or launch a correlated LangGraph + Gemini multi-agent investigation.
          </p>
        </div>
      </div>

      <div className="tabs">
        {TABS.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            type="button"
            className={`tab-btn ${activeTab === id ? 'active' : ''}`}
            onClick={() => {
              setActiveTab(id);
              resetMessages();
            }}
          >
            <Icon size={15} />
            {label}
          </button>
        ))}
      </div>

      {error && (
        <div className="alert-box alert-error">
          <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>{error}</span>
        </div>
      )}

      {/* COMBINED TAB */}
      {activeTab === 'combined' && (
        <form onSubmit={handleCombinedSubmit} className="card stack">
          <div className="alert-box alert-info" style={{ marginBottom: 0 }}>
            <ShieldAlert size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              Triggers LangGraph conditional routing across selected agents, runs cross-domain
              observable correlation, scores incident severity, invokes the Gemini Security Analyst
              (or offline fallback), and creates pending admin approval requests.
            </span>
          </div>

          <div className="form-grid">
            <div className="form-group">
              <label className="form-label">Investigation Title</label>
              <input
                className="form-input"
                value={combTitle}
                onChange={(e) => setCombTitle(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label className="form-label">Shared Account ID (Correlation Key)</label>
              <input
                className="form-input"
                value={combAccount}
                onChange={(e) => setCombAccount(e.target.value)}
                required
              />
            </div>
          </div>

          <div className="row" style={{ gap: 18 }}>
            {[
              ['email', 'Phishing Email Agent'],
              ['url', 'Phishing URL Check'],
              ['network', 'Network Threat Agent'],
              ['uba', 'User Behaviour Agent'],
            ].map(([key, label]) => (
              <label key={key} className="row" style={{ cursor: 'pointer', gap: 7 }}>
                <input
                  type="checkbox"
                  checked={combInclude[key]}
                  onChange={(e) =>
                    setCombInclude((prev) => ({ ...prev, [key]: e.target.checked }))
                  }
                />
                <span>{label}</span>
              </label>
            ))}
          </div>

          <p className="text-muted" style={{ margin: 0, fontSize: 12 }}>
            Uses values configured in the domain tabs (prefilled with synthetic RFC 5737 test data
            for safe academic demonstration — edit any tab before running).
          </p>

          <div>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <><span className="spinner" /> Running LangGraph Pipeline...</> : <><Play size={15} /> Run Combined Investigation</>}
            </button>
          </div>
        </form>
      )}

      {/* NETWORK TAB */}
      {activeTab === 'network' && (
        <form onSubmit={handleNetworkSubmit} className="card stack">
          <div className="form-grid">
            <div className="form-group">
              <label className="form-label">Source IP</label>
              <input className="form-input mono" value={network.src_ip} onChange={(e) => setNetwork({ ...network, src_ip: e.target.value })} required />
            </div>
            <div className="form-group">
              <label className="form-label">Destination IP</label>
              <input className="form-input mono" value={network.dst_ip} onChange={(e) => setNetwork({ ...network, dst_ip: e.target.value })} required />
            </div>
            <div className="form-group">
              <label className="form-label">Source Port</label>
              <input className="form-input" type="number" value={network.src_port} onChange={(e) => setNetwork({ ...network, src_port: e.target.value })} required />
            </div>
            <div className="form-group">
              <label className="form-label">Destination Port</label>
              <input className="form-input" type="number" value={network.dst_port} onChange={(e) => setNetwork({ ...network, dst_port: e.target.value })} required />
            </div>
            <div className="form-group">
              <label className="form-label">Protocol</label>
              <select className="form-select" value={network.protocol} onChange={(e) => setNetwork({ ...network, protocol: e.target.value })}>
                <option value="TCP">TCP</option>
                <option value="UDP">UDP</option>
                <option value="ICMP">ICMP</option>
              </select>
            </div>
            <div className="form-group">
              <label className="form-label">TCP Flags</label>
              <input className="form-input mono" value={network.tcp_flags} onChange={(e) => setNetwork({ ...network, tcp_flags: e.target.value })} placeholder="SYN, SYN,ACK" />
            </div>
            <div className="form-group">
              <label className="form-label">Bytes Sent</label>
              <input className="form-input" type="number" value={network.bytes_sent} onChange={(e) => setNetwork({ ...network, bytes_sent: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Bytes Received</label>
              <input className="form-input" type="number" value={network.bytes_received} onChange={(e) => setNetwork({ ...network, bytes_received: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Distinct Destination Ports</label>
              <input className="form-input" type="number" value={network.distinct_dst_ports} onChange={(e) => setNetwork({ ...network, distinct_dst_ports: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Account ID (optional)</label>
              <input className="form-input" value={network.account_id} onChange={(e) => setNetwork({ ...network, account_id: e.target.value })} />
            </div>
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <><span className="spinner" /> Analyzing Flow...</> : 'Analyze Network Flow'}
            </button>
          </div>
          <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 12 }}>
            <label className="form-label" style={{ display: 'block', marginBottom: 6 }}>
              Batch Import Exported Network Flow CSV (columns: <code className="mono">src_ip, dst_ip, src_port, dst_port</code>, optional stats)
            </label>
            <input
              className="form-input"
              type="file"
              accept=".csv"
              disabled={loading}
              onChange={(e) => handleBatchCsv('network', e.target.files?.[0])}
            />
          </div>
        </form>
      )}

      {/* URL TAB */}
      {activeTab === 'url' && (
        <form onSubmit={handleUrlSubmit} className="card stack">
          <div className="alert-box alert-warn" style={{ marginBottom: 0 }}>
            <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>Strictly passive lexical analysis — AegisAI NEVER visits or fetches submitted URLs.</span>
          </div>
          <div className="form-grid">
            <div className="form-group full">
              <label className="form-label">Suspicious URL</label>
              <input
                className="form-input mono"
                placeholder="http://192.0.2.5@verify-account.support-check.xyz/login"
                value={urlForm.url}
                onChange={(e) => setUrlForm({ ...urlForm, url: e.target.value })}
                required
              />
            </div>
            <div className="form-group">
              <label className="form-label">Sender Email (optional)</label>
              <input className="form-input" value={urlForm.sender_email} onChange={(e) => setUrlForm({ ...urlForm, sender_email: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Account ID (optional)</label>
              <input className="form-input" value={urlForm.account_id} onChange={(e) => setUrlForm({ ...urlForm, account_id: e.target.value })} />
            </div>
          </div>
          <div className="row">
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <><span className="spinner" /> Analyzing URL...</> : 'Analyze URL'}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() =>
                setUrlForm({
                  ...urlForm,
                  url: 'http://192.0.2.5@verify-login-account.support-check.xyz/wallet/confirm',
                  account_id: 'jdoe',
                })
              }
            >
              Load Synthetic Sample
            </button>
          </div>
        </form>
      )}

      {/* EMAIL TAB */}
      {activeTab === 'email' && (
        <form onSubmit={handleEmailSubmit} className="card stack">
          <div className="form-grid">
            <div className="form-group">
              <label className="form-label">Sender Address</label>
              <input className="form-input" required placeholder="it-support@corp-example.com" value={emailForm.sender} onChange={(e) => setEmailForm({ ...emailForm, sender: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Reply-To Address (optional)</label>
              <input className="form-input" placeholder="collector@evil-domain.xyz" value={emailForm.reply_to} onChange={(e) => setEmailForm({ ...emailForm, reply_to: e.target.value })} />
            </div>
            <div className="form-group full">
              <label className="form-label">Subject</label>
              <input className="form-input" placeholder="URGENT: Account Suspended - Reset Password" value={emailForm.subject} onChange={(e) => setEmailForm({ ...emailForm, subject: e.target.value })} />
            </div>
            <div className="form-group full">
              <label className="form-label">Email Body</label>
              <textarea className="form-textarea" required placeholder="Paste suspicious email content..." value={emailForm.body} onChange={(e) => setEmailForm({ ...emailForm, body: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Attachment Names (comma-separated)</label>
              <input className="form-input" placeholder="invoice.docm, receipt.zip" value={emailForm.attachments} onChange={(e) => setEmailForm({ ...emailForm, attachments: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Authentication-Results Header (optional)</label>
              <input className="form-input mono" placeholder="spf=fail; dkim=fail" value={emailForm.auth_results} onChange={(e) => setEmailForm({ ...emailForm, auth_results: e.target.value })} />
            </div>
          </div>
          <div className="row">
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <><span className="spinner" /> Analyzing Email...</> : 'Analyze Email'}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() =>
                setEmailForm({
                  sender: 'helpdesk@corp-example.com',
                  reply_to: 'verify@evil-check.xyz',
                  recipient: 'jdoe@corp-example.com',
                  subject: 'URGENT: Account Suspended - Reset Your Password',
                  body: 'Your account has been locked! Verify your password within 2 hours: http://login-verify.support-check.xyz/auth',
                  attachments: 'invoice_details.docm',
                  account_id: 'jdoe',
                  auth_results: 'spf=fail; dkim=fail',
                })
              }
            >
              Load Synthetic Sample
            </button>
          </div>
        </form>
      )}

      {/* MALWARE TAB */}
      {activeTab === 'malware' && (
        <form onSubmit={handleMalwareSubmit} className="card stack">
          <div className="alert-box alert-warn" style={{ marginBottom: 0 }}>
            <FileWarning size={16} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              Safe static-only analysis (max 10 MB). Uploaded files are stored in non-public
              quarantine with a <code className="mono">.quar</code> extension and are NEVER executed.
            </span>
          </div>
          <div className="form-grid">
            <div className="form-group">
              <label className="form-label">Select File</label>
              <input
                className="form-input"
                type="file"
                onChange={(e) => setMalwareFile(e.target.files?.[0] || null)}
                required
              />
            </div>
            <div className="form-group">
              <label className="form-label">Associated Account ID (optional)</label>
              <input
                className="form-input"
                value={malwareAccount}
                onChange={(e) => setMalwareAccount(e.target.value)}
                placeholder="e.g., jdoe"
              />
            </div>
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <><span className="spinner" /> Scanning Static Indicators...</> : 'Run Static Malware Scan'}
            </button>
          </div>
        </form>
      )}

      {/* USER BEHAVIOUR TAB */}
      {activeTab === 'uba' && (
        <form onSubmit={handleUbaSubmit} className="card stack">
          <div className="form-grid">
            <div className="form-group">
              <label className="form-label">Account ID</label>
              <input className="form-input" required value={ubaForm.account_id} onChange={(e) => setUbaForm({ ...ubaForm, account_id: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Event Type</label>
              <input className="form-input" value={ubaForm.event_type} onChange={(e) => setUbaForm({ ...ubaForm, event_type: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Source IP</label>
              <input className="form-input mono" value={ubaForm.source_ip} onChange={(e) => setUbaForm({ ...ubaForm, source_ip: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Location</label>
              <input className="form-input" value={ubaForm.location} onChange={(e) => setUbaForm({ ...ubaForm, location: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Failed Attempts (Last Hour)</label>
              <input className="form-input" type="number" value={ubaForm.failed_attempts_last_hour} onChange={(e) => setUbaForm({ ...ubaForm, failed_attempts_last_hour: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Bytes Transferred</label>
              <input className="form-input" type="number" value={ubaForm.bytes_transferred} onChange={(e) => setUbaForm({ ...ubaForm, bytes_transferred: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Resource Accessed</label>
              <input className="form-input mono" value={ubaForm.resource_accessed} onChange={(e) => setUbaForm({ ...ubaForm, resource_accessed: e.target.value })} />
            </div>
            <div className="form-group">
              <label className="form-label">Privilege Level</label>
              <select className="form-select" value={ubaForm.privilege_level} onChange={(e) => setUbaForm({ ...ubaForm, privilege_level: e.target.value })}>
                <option value="standard">standard</option>
                <option value="admin">admin</option>
                <option value="root">root</option>
              </select>
            </div>
          </div>
          <div>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? <><span className="spinner" /> Analyzing Behaviour...</> : 'Analyze User Activity'}
            </button>
          </div>
          <div style={{ borderTop: '1px solid var(--border-subtle)', paddingTop: 12 }}>
            <label className="form-label" style={{ display: 'block', marginBottom: 6 }}>
              Batch Import Auth/Login CSV Logs (columns: <code className="mono">account_id, timestamp</code>, optional IP/location/success/bytes)
            </label>
            <input
              className="form-input"
              type="file"
              accept=".csv"
              disabled={loading}
              onChange={(e) => handleBatchCsv('uba', e.target.files?.[0])}
            />
          </div>
        </form>
      )}

      {/* BATCH CSV RESULT */}
      {batchResult && (
        <div className="card stack mt-16">
          <div className="row" style={{ justifyContent: 'space-between' }}>
            <strong>Batch CSV Analysis Complete ({batchResult.filename})</strong>
            <span className="badge badge-ok">
              {batchResult.domain === 'network'
                ? `${batchResult.processed_rows} rows · ${batchResult.suspicious_rows} suspicious`
                : `${batchResult.accounts_analyzed} accounts · ${batchResult.suspicious_accounts} suspicious`}
            </span>
          </div>
          <div className="code-block" style={{ maxHeight: 280 }}>
            {JSON.stringify(batchResult, null, 2)}
          </div>
        </div>
      )}

      {/* SINGLE RESULT */}
      {singleResult && (
        <div className="mt-16">
          <FindingResultCard finding={singleResult} />
        </div>
      )}

      {/* COMBINED INVESTIGATION RESULT */}
      {combinedResult && (
        <div className="stack mt-16">
          <div className="card stack">
            <div className="row" style={{ justifyContent: 'space-between' }}>
              <div className="row">
                <CheckCircle2 size={18} color="#10b981" />
                <strong style={{ fontSize: 16 }}>
                  Investigation Complete — {combinedResult.incident_id || 'No Incident Escalated'}
                </strong>
              </div>
              <div className="row">
                <SeverityBadge level={combinedResult.severity?.level} />
                <StatusBadge status={combinedResult.status} />
                {combinedResult.incident_id && (
                  <Link to="/incidents" className="btn btn-secondary btn-sm">
                    Open in Incidents →
                  </Link>
                )}
              </div>
            </div>

            <div className="grid-3">
              <div className="stat-card" style={{ padding: 12 }}>
                <span className="text-muted" style={{ fontSize: 11 }}>CORRELATION</span>
                <strong>
                  {combinedResult.correlation?.correlated ? 'Correlated' : 'Uncorrelated'} (score{' '}
                  {combinedResult.correlation?.correlation_score})
                </strong>
                <span className="text-muted" style={{ fontSize: 12 }}>
                  {combinedResult.correlation?.summary}
                </span>
              </div>
              <div className="stat-card" style={{ padding: 12 }}>
                <span className="text-muted" style={{ fontSize: 11 }}>SEVERITY SCORE</span>
                <strong>{combinedResult.severity?.numeric_score} / 100</strong>
                <span className="text-muted" style={{ fontSize: 12 }}>
                  Bonus: +{combinedResult.severity?.correlation_bonus} correlation pts
                </span>
              </div>
              <div className="stat-card" style={{ padding: 12 }}>
                <span className="text-muted" style={{ fontSize: 11 }}>PENDING APPROVALS</span>
                <strong>{combinedResult.approval_ids?.length || 0}</strong>
                <span className="text-muted" style={{ fontSize: 12 }}>
                  Requires administrator review
                </span>
              </div>
            </div>

            {combinedResult.llm_analysis && (
              <div
                style={{
                  background: 'var(--bg-input)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: 8,
                  padding: 14,
                }}
                className="stack"
              >
                <div className="row" style={{ justifyContent: 'space-between' }}>
                  <strong>LLM Security Analyst Explanation</strong>
                  <ModeBadge mode={combinedResult.llm_analysis.provider_mode} />
                </div>
                <p style={{ margin: 0 }}>{combinedResult.llm_analysis.executive_summary}</p>
                <p className="text-secondary" style={{ margin: 0, fontSize: 13 }}>
                  {combinedResult.llm_analysis.threat_explanation}
                </p>
                {combinedResult.llm_analysis.fallback_reason && (
                  <div className="text-muted" style={{ fontSize: 12 }}>
                    Fallback reason: {combinedResult.llm_analysis.fallback_reason}
                  </div>
                )}
              </div>
            )}
          </div>

          {combinedResult.findings?.map((f) => (
            <FindingResultCard key={f.result_id} finding={f} />
          ))}
        </div>
      )}
    </div>
  );
}
