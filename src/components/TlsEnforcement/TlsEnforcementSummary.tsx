/**
 * TlsEnforcementSummary — the cluster TLS floor at a glance.
 *
 * One entry per centrally configured surface (API server, ingress
 * controllers, kubelet) saying whether TLS 1.3 is the minimum there, and
 * one entry for APIServer spec.tlsAdherence — always shown, including
 * when the field is not set, because "not set" is itself the answer to
 * "are the other components required to follow the profile?".
 *
 * The surface state prefers the live scan's handshake against that
 * surface's own endpoint; before the first scan it shows the configured
 * value and says so.
 */

import React from 'react';
import {
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Label,
} from '@patternfly/react-core';
import type { ComponentCryptoStatus, TlsProbeTarget } from '@/models/types';
import {
  deriveTlsAdherence,
  deriveTlsFloor,
  STRICT_TLS_ADHERENCE,
} from '@/utils/tlsEnforcement';
import type { TlsFloorSurface } from '@/utils/tlsEnforcement';
import { EDIT_TLS_PROFILE_HREF } from '@/utils/recommendations';

const subtle: React.CSSProperties = {
  fontSize: 'var(--pf-t--global--font--size--xs)',
  color: 'var(--pf-t--global--color--200)',
};

function floorLabel(s: TlsFloorSurface): React.ReactNode {
  if (s.state === 'tls13') return <Label color="green" isCompact>TLS 1.3 only</Label>;
  if (s.state === 'below') {
    return (
      <Label color="orange" isCompact>
        {s.source === 'observed' ? 'Accepts TLS 1.2' : `Minimum ${s.configuredMin}`}
      </Label>
    );
  }
  return <Label color="grey" isCompact>Unknown</Label>;
}

function floorDetail(s: TlsFloorSurface): string {
  const configured =
    s.configuredMin === 'Unknown' ? 'configured minimum unknown' : `configured minimum ${s.configuredMin}`;
  if (s.source === 'observed') return `${configured} · confirmed by live handshake`;
  if (s.source === 'configured') return `${configured} · not yet confirmed by the live scan`;
  return configured;
}

interface TlsEnforcementSummaryProps {
  components: ComponentCryptoStatus[];
  tlsAdherence?: string | null;
  probeResults?: TlsProbeTarget[] | null;
}

export const TlsEnforcementSummary: React.FC<TlsEnforcementSummaryProps> = ({
  components,
  tlsAdherence,
  probeResults,
}) => {
  const surfaces = deriveTlsFloor(components, probeResults);
  const adherence = deriveTlsAdherence(tlsAdherence);

  return (
    <div
      aria-label="Cluster TLS enforcement"
      style={{
        marginTop: 'var(--pf-t--global--spacer--sm)',
        marginBottom: 'var(--pf-t--global--spacer--md)',
      }}
    >
      <DescriptionList isHorizontal isCompact>
        {surfaces.map((s) => (
          <DescriptionListGroup key={`${s.surface}-${s.name}`}>
            <DescriptionListTerm>{s.name}</DescriptionListTerm>
            <DescriptionListDescription>
              {floorLabel(s)} <span style={subtle}>{floorDetail(s)}</span>
            </DescriptionListDescription>
          </DescriptionListGroup>
        ))}
        <DescriptionListGroup>
          <DescriptionListTerm>TLS adherence</DescriptionListTerm>
          <DescriptionListDescription>
            <Label
              color={adherence.strict ? 'green' : adherence.state === 'unknown' ? 'grey' : 'orange'}
              isCompact
            >
              {adherence.label}
            </Label>{' '}
            <span style={subtle}>
              {adherence.state === 'unknown'
                ? 'APIServer spec.tlsAdherence could not be read'
                : adherence.strict
                  ? 'every component must honor the cluster TLS profile'
                  : `only components that already follow the cluster TLS profile are bound by it; ${STRICT_TLS_ADHERENCE} binds all`}
              {' · '}
              <a href={EDIT_TLS_PROFILE_HREF}>APIServer spec.tlsAdherence</a>
            </span>
          </DescriptionListDescription>
        </DescriptionListGroup>
      </DescriptionList>
    </div>
  );
};
