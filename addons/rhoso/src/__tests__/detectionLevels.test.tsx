/**
 * Detection levels: state derived from the backend's answer, and the
 * panel that shows them.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import type { RhosoStatus } from '../types';
import { detectionLevels } from '../utils/detectionLevels';
import { DetectionLevels } from '../components/DetectionLevels';

const status = (extra: Partial<RhosoStatus> = {}): RhosoStatus =>
  ({
    present: true,
    detection: 'ok',
    controlPlanes: [{ namespace: 'osp', name: 'cp' }],
    nodeSets: [],
    certificates: [],
    certificatesState: 'ok',
    ...extra,
  }) as unknown as RhosoStatus;

const states = (s: RhosoStatus | null) => detectionLevels(s).map((l) => l.state);

afterEach(cleanup);

describe('detectionLevels', () => {
  it('level 1 active, agent and sandbox not installed', () => {
    expect(states(status({ serviceCryptoState: 'absent' }))).toEqual([
      'active',
      'not-enabled',
      'not-enabled',
    ]);
  });

  it('a missing agent state reads as not enabled (older backend)', () => {
    expect(states(status())[1]).toBe('not-enabled');
  });

  it('level 2 active when the agent answers', () => {
    expect(states(status({ serviceCryptoState: 'ok' }))[1]).toBe('active');
  });

  it('an agent that is deployed but broken needs attention, not enabling', () => {
    for (const s of ['unreachable', 'invalid'] as const) {
      const two = detectionLevels(status({ serviceCryptoState: s }))[1];
      expect(two.state).toBe('problem');
      expect(two.action).toContain('get pods');
    }
  });

  it('the enable command names the control plane namespace', () => {
    const two = detectionLevels(status({ serviceCryptoState: 'absent' }))[1];
    expect(two.action).toContain('agent-manifest.py -n osp ');
  });

  it('level 1 points at the role only when access is the problem', () => {
    const denied = detectionLevels({ present: null, detection: 'denied' } as unknown as RhosoStatus)[0];
    expect(denied.state).toBe('problem');
    expect(denied.action).toContain('rbac.yaml');
    const none = detectionLevels({ present: false, detection: 'ok' } as unknown as RhosoStatus)[0];
    expect(none.detail).toBe('No OpenStackControlPlane exists.');
    expect(none.action).toBeUndefined();
  });

  const inspected = (over: object = {}) => ({
    source: 'inspected' as const,
    state: 'complete' as const,
    collected: 1,
    images: [],
    staleImages: 0,
    pending: 0,
    failed: 0,
    ...over,
  });

  it('level 3 is active when the backend inspects images in its sandbox', () => {
    const three = detectionLevels(status({ libraries: inspected() }))[2];
    expect(three.state).toBe('active');
    expect(three.action).toBeUndefined();
  });

  it('level 3 does not depend on level 2', () => {
    expect(states(status({ serviceCryptoState: 'absent', libraries: inspected() }))).toEqual([
      'active',
      'not-enabled',
      'active',
    ]);
  });

  it('level 3 says what it is doing while images are inspected', () => {
    const three = detectionLevels(
      status({ libraries: inspected({ state: 'inspecting', pending: 4 }) }),
    )[2];
    expect(three.state).toBe('active');
    expect(three.detail).toBe('Inspecting 4 image(s).');
  });

  it('level 3 needs attention when inspections failed', () => {
    const three = detectionLevels(status({ libraries: inspected({ failed: 2 }) }))[2];
    expect(three.state).toBe('problem');
    expect(three.detail).toContain('2 image(s) could not be inspected');
  });

  it('an admin-collected inventory is not level 3', () => {
    const three = detectionLevels(
      status({ libraries: { source: 'admin', collected: 1, images: [], staleImages: 0 } }),
    )[2];
    expect(three.state).toBe('not-enabled');
    expect(three.detail).toContain('an administrator collected');
    expect(three.action).toContain('sandbox.yaml');
  });

  it('no level ever claims to enable itself', () => {
    for (const l of detectionLevels(status({ serviceCryptoState: 'absent' }))) {
      expect(l.grants.length).toBeGreaterThan(20);
    }
  });
});

describe('DetectionLevels panel', () => {
  it('is collapsed with a count when nothing is wrong', () => {
    render(<DetectionLevels data={status({ serviceCryptoState: 'ok' })} />);
    const toggle = screen.getByRole('button', { name: 'Detection levels: 2 of 3 active' });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText('2. Service-level crypto')).toBeTruthy();
  });

  it('opens by itself when a level needs attention', () => {
    render(<DetectionLevels data={status({ serviceCryptoState: 'unreachable' })} />);
    const toggle = screen.getByRole('button', { name: 'Detection levels: 1 of 3 active' });
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText('Needs attention')).toBeTruthy();
    expect(screen.getByText('The agent is deployed but did not answer.')).toBeTruthy();
  });

  it('counts all three when every level is on', () => {
    render(
      <DetectionLevels
        data={status({
          serviceCryptoState: 'ok',
          libraries: {
            source: 'inspected',
            state: 'complete',
            collected: 1,
            images: [],
            staleImages: 0,
          },
        })}
      />,
    );
    expect(screen.getByRole('button', { name: 'Detection levels: 3 of 3 active' })).toBeTruthy();
  });
});
