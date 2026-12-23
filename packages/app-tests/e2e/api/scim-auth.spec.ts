import { expect, test } from '@playwright/test';

import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { prisma } from '@documenso/prisma';
import { seedUser } from '@documenso/prisma/seed/users';

const SCIM_URL = `${NEXT_PUBLIC_WEBAPP_URL()}/api/scim/v2`;

test('[SCIM] user endpoints reject requests without a valid token', async ({ request }) => {
  const { user } = await seedUser();
  const newEmail = `scim-${user.id}@example.com`;

  const patch = {
    schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'replace', path: 'userName', value: newEmail }],
  };

  const create = {
    schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'],
    userName: newEmail,
    active: true,
  };

  const invalidHeaders: Record<string, string>[] = [{}, { Authorization: 'Bearer invalid' }];

  for (const headers of invalidHeaders) {
    const responses = await Promise.all([
      request.get(`${SCIM_URL}/Users`, { headers }),
      request.get(`${SCIM_URL}/Users/${user.id}`, { headers }),
      request.post(`${SCIM_URL}/Users`, { headers, data: create }),
      request.put(`${SCIM_URL}/Users/${user.id}`, { headers, data: create }),
      request.patch(`${SCIM_URL}/Users/${user.id}`, { headers, data: patch }),
      request.delete(`${SCIM_URL}/Users/${user.id}`, { headers }),
    ]);

    // A 500 means NEXT_PRIVATE_SCIM_TOKEN is not set, which is also rejected by the middleware.
    for (const response of responses) {
      expect([401, 500]).toContain(response.status());
    }
  }

  const unchanged = await prisma.user.findUniqueOrThrow({ where: { id: user.id } });
  expect(unchanged.email).toBe(user.email);
  expect(await prisma.user.count({ where: { email: newEmail } })).toBe(0);
});
