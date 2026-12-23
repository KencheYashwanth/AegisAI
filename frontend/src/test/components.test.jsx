import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ModeBadge, SeverityBadge, StatusBadge } from '../components/Badges';
import { ErrorBoundary } from '../components/ErrorBoundary';
import { FindingResultCard } from '../components/FindingResultCard';

describe('AegisAI UI Smoke Tests', () => {
  it('renders severity, status, and detection mode badges', () => {
    render(
      <div>
        <SeverityBadge level="Critical" />
        <StatusBadge status="executed_simulated" />
        <ModeBadge mode="rule_based_baseline" />
      </div>
    );
    expect(screen.getByText('Critical')).toBeInTheDocument();
    expect(screen.getByText('executed simulated')).toBeInTheDocument();
    expect(screen.getByText('rule based baseline')).toBeInTheDocument();
  });

  it('renders FindingResultCard with THREAT CONFIDENCE and limitations', () => {
    render(
      <FindingResultCard
        finding={{
          result_id: 'PHI-1234',
          agent_name: 'phishing_agent',
          category: 'url',
          is_suspicious: true,
          verdict: 'suspicious',
          confidence: 0.72,
          evidence_strength: 'moderate',
          detection_mode: 'rule_based_baseline',
          duration_ms: 0.4,
          summary: 'Detected suspicious URL keyword pattern.',
          indicators: [
            {
              code: 'PHISH_SUSPICIOUS_TLD',
              source: 'rule',
              severity_hint: 'Medium',
              description: "Domain uses '.xyz'.",
            },
          ],
          recommended_actions: ['Do not visit the URL.'],
          limitations: ['Passive lexical check only.'],
        }}
      />
    );
    expect(screen.getByText('THREAT CONFIDENCE')).toBeInTheDocument();
    expect(screen.getByText('72.0%')).toBeInTheDocument();
    expect(screen.getByText('PHISH_SUSPICIOUS_TLD')).toBeInTheDocument();
    expect(screen.getByText('Passive lexical check only.')).toBeInTheDocument();
  });

  it('catches render errors cleanly in ErrorBoundary', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    function CrashComponent() {
      throw new Error('Boom render crash');
    }
    render(
      <ErrorBoundary>
        <CrashComponent />
      </ErrorBoundary>
    );
    expect(screen.getByText('Something went wrong')).toBeInTheDocument();
    expect(screen.getByText('Boom render crash')).toBeInTheDocument();
    spy.mockRestore();
  });
});
