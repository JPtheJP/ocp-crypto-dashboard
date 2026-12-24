/**
 * Body of the "OpenStack (RHOSO) Cryptography" tab contributed to the
 * crypto-dashboard page.
 *
 * The tab itself is shown whenever the OpenStackControlPlane resource
 * type exists on the cluster (a console feature flag, see
 * console-extensions.json). Whether a control plane actually exists, and
 * whether this add-on may read it, is the backend's answer — so every
 * other case is explained here instead of leaving an empty panel.
 */

import React from 'react';
import { Alert, Spinner } from '@patternfly/react-core';
import { RhosoSection } from './components/RhosoSection';
import { useRhoso } from './rhosoStore';

const RhosoTab: React.FC = () => {
  const { data, present, scanning, error, rescan } = useRhoso();

  if (present && data) {
    return <RhosoSection data={data} scanning={scanning} error={error} rescan={rescan} />;
  }
  if (!data) {
    return error ? (
      <Alert variant="warning" isInline title="OpenStack scanner unavailable">
        The RHOSO add-on&apos;s backend did not answer ({error}). Check the{' '}
        <code>crypto-dashboard-rhoso</code> Deployment.
      </Alert>
    ) : (
      <Spinner size="lg" aria-label="Loading OpenStack cryptography" />
    );
  }
  if (data.present === false) {
    return (
      <Alert variant="info" isInline title="No OpenStack control plane found">
        The OpenStack resource types are installed on this cluster, but no{' '}
        <code>OpenStackControlPlane</code> exists. This tab fills in once one
        is created.
      </Alert>
    );
  }
  return (
    <Alert variant="warning" isInline title="Cannot tell whether OpenStack is deployed">
      The RHOSO add-on&apos;s backend could not list{' '}
      <code>OpenStackControlPlane</code> resources
      {data.detection === 'denied' ? ' (access denied)' : ''}. Apply the
      add-on&apos;s read-only role, <code>deploy/rbac.yaml</code>.
    </Alert>
  );
};

export default RhosoTab;
