/**
 * What a RHOSO tab shows when there is no control plane to report on:
 * still loading, backend down, no control plane, or no permission.
 * Returns null when a control plane is present.
 */

import React from 'react';
import { Alert, Spinner } from '@patternfly/react-core';
import type { RhosoState } from '../rhosoStore';

export const RhosoUnavailable: React.FC<{ state: RhosoState }> = ({ state }) => {
  const { data, present, error } = state;
  if (present && data) return null;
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
