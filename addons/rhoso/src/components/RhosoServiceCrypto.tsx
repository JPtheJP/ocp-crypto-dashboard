/**
 * Tab: service-level crypto of the OpenStack services (RHOSO).
 *
 * The port scan shows what the services NEGOTIATE; this tab shows how
 * they are CONFIGURED and what their images are capable of — the facts
 * that live inside the control plane namespace. They are read there by a
 * separate agent (no API access, selected read-only files) and relayed by
 * the prober, which itself has no access to that namespace. Barbican and
 * Keystone key rotation come from their custom resources.
 */

import React from 'react';
import {
  Button,
  Card,
  CardBody,
  CardTitle,
  DescriptionList,
  DescriptionListDescription,
  DescriptionListGroup,
  DescriptionListTerm,
  Flex,
  FlexItem,
  Label,
} from '@patternfly/react-core';
import { SyncAltIcon } from '@patternfly/react-icons';
import { Table, Thead, Tbody, Tr, Th, Td } from '@patternfly/react-table';
import type { RhosoChoice, RhosoRabbitTls, RhosoStatus } from '../types';
import {
  groupHttpdTls,
  librariesOf,
  pqReadinessByComponent,
  type PqReadinessRow,
} from '../utils/rhoso';
import { DataSourceTag } from './DataSourceTag';

const noteStyle: React.CSSProperties = {
  fontSize: 'var(--pf-t--global--font--size--xs)',
  color: 'var(--pf-t--global--color--200)',
};

function readinessLabel(row: PqReadinessRow): React.ReactNode {
  switch (row.state) {
    case 'post-quantum':
      return <Label color="green">Post-quantum</Label>;
    case 'partial':
      return <Label color="orange">Partly post-quantum</Label>;
    case 'blocked-by-image':
      return <Label color="red">Blocked by image</Label>;
    case 'capable-not-negotiated':
      return <Label color="orange">Capable, not negotiated</Label>;
    case 'no-tls':
      return <Label color="grey">No TLS port</Label>;
    default:
      return <Label color="red">Classical only</Label>;
  }
}

function libraryText(row: PqReadinessRow): string {
  const versions = row.opensslVersions.length
    ? `OpenSSL ${row.opensslVersions.join(', ')}`
    : '';
  switch (row.library) {
    case 'capable':
      return `${versions} — can negotiate ML-KEM`;
    case 'incapable':
      return `${versions} — cannot negotiate ML-KEM`;
    case 'mixed':
      return `${versions} — only some images can negotiate ML-KEM`;
    default:
      return 'not collected';
  }
}

function choiceText(choice: RhosoChoice | null | undefined): string {
  if (!choice) return 'unknown';
  const value = choice.value ?? 'unrecognised value';
  return choice.source === 'default' ? `${value} (service default)` : value;
}

function versionsText(tls: RhosoRabbitTls | null): string {
  return tls?.versions?.length
    ? tls.versions.join(', ')
    : 'versions not pinned';
}

const STORE_NAMES: Record<string, string> = {
  simple_crypto: 'simple_crypto (software key store)',
  pkcs11: 'pkcs11 (hardware security module)',
};

const Group: React.FC<{ term: string; children: React.ReactNode }> = ({
  term,
  children,
}) => (
  <DescriptionListGroup>
    <DescriptionListTerm>{term}</DescriptionListTerm>
    <DescriptionListDescription>{children}</DescriptionListDescription>
  </DescriptionListGroup>
);

interface RhosoServiceCryptoProps {
  data: RhosoStatus;
  /** The OpenStack scan is shared with the OpenStack tab. */
  scanning?: boolean;
  rescan?: () => void;
}

export const RhosoServiceCrypto: React.FC<RhosoServiceCryptoProps> = ({
  data,
  scanning = false,
  rescan,
}) => {
  const sc = data.serviceCrypto ?? null;
  const rows = pqReadinessByComponent(data);
  const hasScan = (data.scan?.results ?? []).length > 0;
  const libraries = librariesOf(data);
  const incapable = libraries
    ? libraries.images.filter((i) => i.mlKemCapable === false).length
    : 0;
  const keystoneApi = (data.keystoneApi ?? [])[0];
  const dbClients = sc?.databaseClients ?? [];
  const dbTls = dbClients.filter(
    (d) => d.tls === true && d.caSet === true,
  ).length;

  return (
    <Card>
      <CardTitle>
        <Flex
          alignItems={{ default: 'alignItemsCenter' }}
          justifyContent={{ default: 'justifyContentSpaceBetween' }}
        >
          <FlexItem>
            RHOSO service-level crypto <DataSourceTag kind="derivable" />
          </FlexItem>
          {rescan && (
            <FlexItem>
              <Button
                variant="secondary"
                icon={<SyncAltIcon />}
                onClick={rescan}
                isDisabled={scanning}
              >
                {scanning ? 'Scanning…' : 'Rescan OpenStack'}
              </Button>
            </FlexItem>
          )}
        </Flex>
      </CardTitle>
      <CardBody>
        {!sc && (
          <p style={noteStyle}>
            {data.serviceCryptoState === 'absent' || !data.serviceCryptoState
              ? 'The service-crypto agent is not deployed in the OpenStack namespace, so service configuration and image capability are not shown. Barbican and Keystone key rotation below come from their custom resources.'
              : `The service-crypto agent did not give a usable answer (${data.serviceCryptoState}).`}
          </p>
        )}

        {hasScan && (
          <>
            <p
              style={{
                ...noteStyle,
                marginTop: 'var(--pf-t--global--spacer--sm)',
              }}
            >
              Post-quantum key exchange per component: what the handshakes
              observed, and whether the component&apos;s images could do better.
            </p>
            <Table
              aria-label="Post-quantum readiness by component"
              variant="compact"
            >
              <Thead>
                <Tr>
                  <Th>Component</Th>
                  <Th>Readiness</Th>
                  <Th>Key exchange observed</Th>
                  <Th>Crypto library</Th>
                </Tr>
              </Thead>
              <Tbody>
                {rows.map((row) => (
                  <Tr key={row.component}>
                    <Td>{row.component}</Td>
                    <Td>{readinessLabel(row)}</Td>
                    <Td>
                      {row.encryptedPorts === 0
                        ? '—'
                        : `${row.keyExchanges.join(', ') || 'unknown'} — ML-KEM on ${row.pqPorts} of ${row.encryptedPorts} ports`}
                    </Td>
                    <Td>{libraryText(row)}</Td>
                  </Tr>
                ))}
              </Tbody>
            </Table>
          </>
        )}

        <DescriptionList
          isHorizontal
          isCompact
          aria-label="Service-level crypto settings"
          style={{ marginTop: 'var(--pf-t--global--spacer--md)' }}
        >
          {sc &&
            groupHttpdTls(sc.httpd).map((g) => (
              <Group
                key={g.services.join(',')}
                term={`API front ends (${g.services.length})`}
              >
                {g.protocols
                  ? g.protocols.join(', ')
                  : 'TLS versions not readable'}
                {g.cipherSuite ? `; TLS 1.2 ciphers ${g.cipherSuite}` : ''}
                {g.groups
                  ? `; key-exchange groups ${g.groups}`
                  : '; key-exchange groups not pinned (library default)'}
                <div style={noteStyle}>{g.services.join(', ')}</div>
              </Group>
            ))}
          {sc && dbClients.length > 0 && (
            <Group term="Database clients">
              {dbTls} of {dbClients.length} service configurations require TLS
              with a CA bundle
            </Group>
          )}
          {sc?.keystone && (
            <Group term="Keystone tokens">
              {choiceText(sc.keystone.tokenProvider)}
              {sc.keystone.tokenProvider?.value === 'fernet' &&
                ' — AES-128-CBC with HMAC-SHA256'}
              {keystoneApi?.fernetRotationDays != null &&
                `; keys rotated every ${keystoneApi.fernetRotationDays} day(s)`}
              {keystoneApi?.fernetMaxActiveKeys != null &&
                `, ${keystoneApi.fernetMaxActiveKeys} kept`}
            </Group>
          )}
          {!sc?.keystone && keystoneApi?.fernetRotationDays != null && (
            <Group term="Keystone key rotation">
              every {keystoneApi.fernetRotationDays} day(s)
              {keystoneApi.fernetMaxActiveKeys != null &&
                `, ${keystoneApi.fernetMaxActiveKeys} keys kept`}
            </Group>
          )}
          {sc?.keystone && (
            <Group term="Keystone passwords">
              {choiceText(sc.keystone.passwordHash)}
            </Group>
          )}
          {(data.barbican ?? []).map((b) => (
            <Group
              key={`${b.namespace}/${b.name}`}
              term="Barbican secret store"
            >
              {b.defaultSecretStore
                ? (STORE_NAMES[b.defaultSecretStore] ?? b.defaultSecretStore)
                : 'not set in the custom resource'}
              {b.hsmConfigured ? '; HSM configured' : '; no HSM configured'}
              <div style={noteStyle}>from the Barbican custom resource</div>
            </Group>
          ))}
          {sc?.galera.map((g) => (
            <Group key={g.service} term={`Galera ${g.service}`}>
              replication TLS{' '}
              {g.replicationTls === true
                ? 'on'
                : g.replicationTls === false
                  ? 'off'
                  : 'not set'}
              {g.replicationCipher &&
                `; replication cipher ${g.replicationCipher}`}
              {g.replicationCipherSetAtRuntime &&
                '; replication cipher chosen by a start-up script (see port 4567 in the OpenStack tab)'}
              {g.tlsVersions
                ? `; ${g.tlsVersions.join(', ')}`
                : '; TLS versions not pinned'}
            </Group>
          ))}
          {sc?.rabbitmq.map((r) => (
            <Group key={r.service} term={`RabbitMQ ${r.service}`}>
              {versionsText(r)}
              {r.verifyPeer === false && '; client certificates not verified'}
              {r.verifyPeer === true && '; client certificates verified'}
              {r.interNodeTls
                ? `; inter-node TLS on (${versionsText(r.interNode)})`
                : '; inter-node TLS not configured'}
            </Group>
          ))}
          {sc?.memcached.map((m) => (
            <Group key={m.service} term={`Memcached ${m.service}`}>
              TLS {m.tlsEnabled ? 'on' : 'off'}
              {m.plaintextListener && '; plaintext listener also on'}
              {!m.minVersionPinned && '; minimum TLS version not pinned'}
            </Group>
          ))}
          {sc && sc.sshKeys.length > 0 && (
            <Group term="SSH keys">
              {sc.sshKeys
                .map((k) => `${k.source}: ${k.type ?? 'unrecognised type'}`)
                .join('; ')}
            </Group>
          )}
          {(sc || libraries) && (
            <Group term="Library inventory">
              {libraries ? (
                <>
                  {libraries.images.length} service images, {incapable} cannot
                  negotiate ML-KEM
                  {libraries.collected &&
                    `; ${libraries.source === 'inspected' ? 'latest' : 'collected'} ${new Date(libraries.collected * 1000).toISOString().slice(0, 10)}`}
                  {libraries.state === 'inspecting' && (
                    <>
                      {' '}
                      <Label color="blue" isCompact>
                        inspecting {libraries.pending ?? 0} more
                      </Label>
                    </>
                  )}
                  {libraries.state !== 'inspecting' &&
                    (libraries.pending ?? 0) > 0 && (
                      <>; {libraries.pending} not inspected yet</>
                    )}
                  {(libraries.failed ?? 0) > 0 && (
                    <>; {libraries.failed} failed</>
                  )}
                  {libraries.staleImages > 0 && (
                    <>
                      {' '}
                      <Label color="orange" isCompact>
                        out of date
                      </Label>
                    </>
                  )}
                  <div style={noteStyle}>
                    {libraries.source === 'inspected'
                      ? 'each image is run once, alone, in the sandbox namespace; Rescan OpenStack inspects new images'
                      : 'collected by an administrator with collect-libraries.py'}
                  </div>
                </>
              ) : (
                'not available — enable image inspection (detection level 3), or run collect-libraries.py'
              )}
            </Group>
          )}
        </DescriptionList>

        {sc && (sc.uncoveredServices ?? []).length > 0 && (
          <p style={{ marginTop: 'var(--pf-t--global--spacer--sm)' }}>
            <Label color="orange" isCompact>
              not covered
            </Label>{' '}
            {(sc.uncoveredServices ?? []).join(', ')} — enabled after the
            agent&apos;s file list was generated; run agent-manifest.py to
            add them.
          </p>
        )}

        {sc && (
          <p
            style={{
              ...noteStyle,
              marginTop: 'var(--pf-t--global--spacer--sm)',
            }}
          >
            Rescan OpenStack re-reads the agent, rechecks which services are
            covered and whether the library inventory is current. Read inside
            the OpenStack namespace by an agent with no API access (
            {sc.inputCount} selected files); this dashboard has no access to
            that namespace.
          </p>
        )}
      </CardBody>
    </Card>
  );
};
