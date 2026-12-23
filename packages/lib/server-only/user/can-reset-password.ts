type CanResetPasswordOptions = {
  password: string | null;
  accounts: { id: string }[];
};

/**
 * A password reset may only replace an existing password, never create the first one.
 *
 * Users without a password (e.g. provisioned by SCIM) and users linked to an SSO
 * account must sign in through SSO, otherwise a reset would bypass its MFA.
 */
export const canResetPassword = ({ password, accounts }: CanResetPasswordOptions) => {
  return password !== null && accounts.length === 0;
};
