/**
 * Data-provenance tag, same palette and wording as the core dashboard's
 * (src/components/DataSourceTag.tsx there). Repeated because an add-on
 * cannot import source from another plugin; only the two kinds this
 * add-on uses are kept.
 */

import React from 'react';
import { Label } from '@patternfly/react-core';

export type DataSourceKind = 'available-today' | 'derivable';

const PALETTE: Record<DataSourceKind, { text: string; color: 'green' | 'blue' }> = {
  'available-today': { text: 'Available today', color: 'green' },
  derivable: { text: 'Derivable', color: 'blue' },
};

export const DataSourceTag: React.FC<{ kind: DataSourceKind }> = ({ kind }) => {
  const entry = PALETTE[kind];
  return (
    <Label color={entry.color} isCompact>
      {entry.text}
    </Label>
  );
};
