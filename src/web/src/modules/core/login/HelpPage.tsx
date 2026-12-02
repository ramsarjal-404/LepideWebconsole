import { Button } from '@lepide/ds-react';
import { useNavigate } from 'react-router';
import { LoginStepPage } from './LoginStepPage';

/** `/login/help` (login.md §2.8): who can reset a password. No request, no primary. */
export function HelpPage() {
  const navigate = useNavigate();
  return (
    <LoginStepPage
      title="Reset your password"
      text="Contact a Lepide administrator in your organisation to have your password reset. If you sign in with your Active Directory account, change your password in Active Directory."
      backLink={false}
    >
      <Button block onClick={() => navigate('/login')}>
        Back to sign in
      </Button>
    </LoginStepPage>
  );
}
