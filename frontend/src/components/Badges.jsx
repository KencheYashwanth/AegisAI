import React from 'react';

export function SeverityBadge({ level }) {
  const val = String(level || 'Informational').toLowerCase();
  let cls = 'badge-info';
  if (val === 'critical') cls = 'badge-critical';
  else if (val === 'high') cls = 'badge-high';
  else if (val === 'medium') cls = 'badge-medium';
  else if (val === 'low') cls = 'badge-low';
  return <span className={`badge ${cls}`}>{level || 'Informational'}</span>;
}

export function StatusBadge({ status }) {
  const val = String(status || '').toLowerCase();
  let cls = 'badge-neutral';
  if (['completed', 'benign', 'ok', 'resolved', 'contained', 'approved', 'executed_simulated'].includes(val)) {
    cls = 'badge-ok';
  } else if (['failed', 'rejected', 'critical'].includes(val)) {
    cls = 'badge-critical';
  } else if (['pending', 'investigating', 'escalated', 'suspicious'].includes(val)) {
    cls = 'badge-medium';
  } else if (['open', 'running'].includes(val)) {
    cls = 'badge-low';
  }
  const label = String(status || 'unknown').replaceAll('_', ' ');
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function ModeBadge({ mode }) {
  if (!mode) return null;
  const isHybrid = mode.includes('hybrid') || mode.includes('gemini_live');
  return (
    <span className={`badge ${isHybrid ? 'badge-purple' : 'badge-neutral'}`}>
      {mode.replaceAll('_', ' ')}
    </span>
  );
}

export function formatDateTime(value) {
  if (!value) return '—';
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return String(value);
  return d.toLocaleString();
}
