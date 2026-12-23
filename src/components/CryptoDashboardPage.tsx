/**
 * CryptoDashboardPage — main dashboard page component.
 *
 * Restructured to the team-blessed mockup ("Cryptography posture" view):
 * a posture rollup banner, four provenance-tagged status cards, upgraded
 * component table with per-row provenance and CR deep-links, and a derived
 * recommendations list. The two long detail views — the live scan with
 * route-termination badges + ACS boundary note, and the certificate
 * inventory with algorithm distribution + expiry warnings — are tabs
 * under the node crypto policy, so the recommendations stay within reach
 * instead of below two long tables. Every panel carries a data-source
 * tag and the legend at the top explains the palette.
 */

import React from 'react';
import {
  PageSection,
  Title,
  Grid,
  GridItem,
  Spinner,
  Alert,
  Divider,
  Tab,
  Tabs,
  TabTitleText,
} from '@patternfly/react-core';
import { DocumentTitle } from '@openshift-console/dynamic-plugin-sdk';
import { useClusterCryptoConfig } from '@/hooks/useClusterCryptoConfig';
import { useTlsProbe } from '@/hooks/useTlsProbe';
import { useFipsStatus } from '@/hooks/useFipsStatus';
import { summarizeProbe } from '@/utils/tlsProbe';
import { derivePosture, certCounts } from '@/utils/posture';
import { deriveRecommendations } from '@/utils/recommendations';
import { DataSourceTag, DATA_SOURCE_LEGEND } from './DataSourceTag';
import { PostureBanner } from './PostureBanner';
import { KeyExchangeCard } from './StatusCards/KeyExchangeCard';
import { SignatureCard } from './StatusCards/SignatureCard';
import { FipsCard } from './StatusCards/FipsCard';
import { OperatorsCard } from './StatusCards/OperatorsCard';
import { ComponentTable } from './ComponentTable/ComponentTable';
import { CryptoPolicySection } from './CryptoPolicy/CryptoPolicySection';
import { CertificateInventory } from './Certificates/CertificateInventory';
import { LiveProbeSection } from './LiveProbe/LiveProbeSection';
import { Recommendations } from './Recommendations/Recommendations';
import { TabLabel } from './TabLabel';
import { ContributedBoundary, ContributedTabBody } from './ContributedTab';
import { useDetailTabs } from '@/hooks/useDetailTabs';
import { TlsEnforcementSummary } from './TlsEnforcement/TlsEnforcementSummary';

import './CryptoDashboardPage.css';


const CryptoDashboardPage: React.FC = () => {
  const [activeTab, setActiveTab] = React.useState<string>('live');
  const state = useClusterCryptoConfig();
  const probe = useTlsProbe();
  const fips = useFipsStatus();
  // Tabs contributed by other console plugins (src/extensions/detailTab.ts).
  const contributedTabs = useDetailTabs();

  // A contributed tab can go away while it is selected (its plugin was
  // disabled, or the feature flag it requires turned off): fall back to
  // the first built-in tab instead of showing an empty panel.
  const activeTabKnown =
    activeTab === 'live' ||
    activeTab === 'certificates' ||
    contributedTabs.some((t) => t.id === activeTab);
  React.useEffect(() => {
    if (!activeTabKnown) setActiveTab('live');
  }, [activeTabKnown]);

  if (!state.loaded) {
    return (
      <>
        <DocumentTitle>Cluster Cryptography</DocumentTitle>
        <PageSection>
          <div className="crypto-dashboard__loading">
            <Spinner size="xl" />
            <p>Loading cluster crypto configuration…</p>
          </div>
        </PageSection>
      </>
    );
  }

  // --- Posture rollup (observed counts beat configured inference) ---
  const probeSummary =
    probe.data && probe.data.results.length > 0
      ? summarizeProbe(probe.data.results)
      : null;
  const posture = derivePosture({
    probe: probeSummary
      ? { pqCount: probeSummary.pqReady, total: probeSummary.total }
      : null,
    config: {
      enabledCount: state.components.filter((c) => c.mlKemEnabled).length,
      total: state.components.length,
    },
    certs: certCounts(state.certificates),
  });

  // Rough operator-observation proxy for the self-report shell: distinct
  // namespaces seen by the live scan (honest — namespaces, not operators).
  const observedNamespaces = probeSummary
    ? new Set(probe.data?.results.map((r) => r.namespace)).size
    : null;

  const recommendations = deriveRecommendations(
    state,
    probeSummary,
    undefined,
    probe.data?.results,
  );

  return (
    // No <Page> wrapper: the console host already renders the Page chrome
    // (masthead, sidebar, main area) around plugin routes. A nested Page
    // adds a second PatternFly page layout layer with its own padding
    // context — which shifted the dashboard content to the right.
    <>
      <DocumentTitle>Cluster Cryptography</DocumentTitle>
      <PageSection variant="default">
        <Title headingLevel="h1" size="2xl">
          Cluster Cryptography
        </Title>
        <p className="crypto-dashboard__subtitle">
          Cryptographic posture overview — TLS versions, post-quantum key
          exchange (ML-KEM), and post-quantum signatures (ML-DSA).
        </p>
        <p
          className="crypto-dashboard__subtitle"
          style={{ fontSize: 'var(--pf-t--global--font--size--xs)' }}
        >
          {DATA_SOURCE_LEGEND}
        </p>
      </PageSection>

      {/* Posture rollup banner */}
      <PageSection>
        <PostureBanner summary={posture} />
      </PageSection>

      {state.error && (
        <PageSection>
          <Alert variant="warning" title="Partial data" isInline>
            Some data could not be loaded: {state.error}
          </Alert>
        </PageSection>
      )}

      {/* Four provenance-tagged status cards */}
      <PageSection>
        <Grid hasGutter>
          <GridItem md={6} lg={3}>
            <KeyExchangeCard
              probeSummary={probeSummary}
              configEnabledCount={
                state.components.filter((c) => c.mlKemEnabled).length
              }
              configTotal={state.components.length}
            />
          </GridItem>
          <GridItem md={6} lg={3}>
            <SignatureCard certificates={state.certificates} />
          </GridItem>
          <GridItem md={6} lg={3}>
            <FipsCard summary={fips} />
          </GridItem>
          <GridItem md={6} lg={3}>
            <OperatorsCard observedNamespaces={observedNamespaces} />
          </GridItem>
        </Grid>
      </PageSection>

      <Divider />

      {/* Component detail table (configured surfaces) */}
      <PageSection>
        <Title headingLevel="h2" size="xl">
          Component Configuration{' '}
          <DataSourceTag kind="available-today" />
        </Title>
        <TlsEnforcementSummary
          components={state.components}
          tlsAdherence={state.tlsAdherence}
          probeResults={probe.data?.results}
        />
        <ComponentTable components={state.components} />
      </PageSection>

      <Divider />

      {/* Node crypto policy */}
      <PageSection>
        <CryptoPolicySection
          nodePolicies={state.nodePolicies}
          sourceTag="available-today"
        />
      </PageSection>

      <Divider />

      {/* Detail views as tabs. Panels mount on first selection and stay
          mounted, so switching back does not lose table state. */}
      <PageSection>
        <Tabs
          activeKey={activeTabKnown ? activeTab : 'live'}
          onSelect={(_event, key) => setActiveTab(String(key))}
          aria-label="Cryptography detail views"
          mountOnEnter
        >
          {[
          /* Live TLS liveness scan (prober sidecar) */
          <Tab
            key="live"
            eventKey="live"
            title={
              <TabLabel
                text="Live TLS Liveness Scan"
                count={probe.data ? probe.data.results.length : null}
                countLabel="endpoints probed"
                busy={probe.scanning}
              />
            }
          >
            <div className="crypto-dashboard__tab-body">
              <LiveProbeSection
                data={probe.data}
                scanning={probe.scanning}
                error={probe.error}
                rescan={probe.rescan}
              />
            </div>
          </Tab>,
          /* Certificate inventory (derivable) */
          <Tab
            key="certificates"
            eventKey="certificates"
            title={
              <TabLabel
                text="Certificate Inventory"
                count={state.certificates.length}
                countLabel="certificates"
              />
            }
          >
            <div className="crypto-dashboard__tab-body">
              <CertificateInventory
                certificates={state.certificates}
                sourceTag="derivable"
              />
            </div>
          </Tab>,
          /* Tabs contributed by other plugins, after the built-in ones */
          ...contributedTabs.map((tab) => (
            <Tab
              key={tab.id}
              eventKey={tab.id}
              title={
                tab.Label ? (
                  <ContributedBoundary
                    fallback={<TabTitleText>{tab.name}</TabTitleText>}
                  >
                    <tab.Label name={tab.name} TabLabel={TabLabel} />
                  </ContributedBoundary>
                ) : (
                  <TabTitleText>{tab.name}</TabTitleText>
                )
              }
            >
              <div className="crypto-dashboard__tab-body">
                <ContributedTabBody
                  name={tab.name}
                  pluginName={tab.pluginName}
                  Component={tab.Component}
                />
              </div>
            </Tab>
          )),
          ]}
        </Tabs>
      </PageSection>

      <Divider />

      {/* Actionable findings */}
      <PageSection>
        <Title headingLevel="h2" size="xl">
          Recommendations
        </Title>
        <Recommendations items={recommendations} />
      </PageSection>
    </>
  );
};

export default CryptoDashboardPage;
