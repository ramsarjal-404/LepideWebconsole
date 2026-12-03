import { EmptyState, LepideProvider, ThemeProvider, ToastProvider, TooltipHost, type LinkProps } from '@lepide/ds-react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState } from 'react';
import { Link, RouterProvider, createBrowserRouter, createMemoryRouter, type RouteObject } from 'react-router';
import { EnrolPage } from '../modules/core/login/EnrolPage';
import { HelpPage } from '../modules/core/login/HelpPage';
import { LoginPage } from '../modules/core/login/LoginPage';
import { PasswordPage } from '../modules/core/login/PasswordPage';
import { VerifyPage } from '../modules/core/login/VerifyPage';
import { HomePage } from '../modules/core/home/HomePage';
import { RoleManagementPage } from '../modules/core/roles/RoleManagementPage';
import { ApplicationUrlPage } from '../modules/core/settings/ApplicationUrlPage';
import { GeneralSettingsPage } from '../modules/core/settings/GeneralSettingsPage';
import { LogsPage } from '../modules/core/settings/LogsPage';
import { SettingsIndex } from '../shared/settings-layout/SettingsLayout';
import { ConsoleShell } from './shell/ConsoleShell';

/** The router's link for the design system's internal navigation (breadcrumbs, section navigation). */
function RouterLink({ to, ...rest }: LinkProps) {
  return <Link to={to} {...rest} />;
}

export const routes: RouteObject[] = [
  { path: '/login', element: <LoginPage /> },
  { path: '/login/verify', element: <VerifyPage /> },
  { path: '/login/enrol', element: <EnrolPage /> },
  { path: '/login/password', element: <PasswordPage /> },
  { path: '/login/help', element: <HelpPage /> },
  {
    element: <ConsoleShell />,
    children: [
      { path: '/', element: <HomePage /> },
      { path: '/settings', element: <SettingsIndex /> },
      { path: '/settings/general', element: <GeneralSettingsPage /> },
      { path: '/settings/role-management', element: <RoleManagementPage /> },
      { path: '/settings/logs', element: <LogsPage /> },
      { path: '/settings/application-url', element: <ApplicationUrlPage /> },
      { path: '*', element: <EmptyState title="Page not found" message="Check the address, or go back to Home." /> },
    ],
  },
];

/** The application: providers once at the root (design specification §0), then the routes. `initialPath` is for tests. */
export function App({ initialPath }: { initialPath?: string }) {
  const [queryClient] = useState(() => new QueryClient());
  const [router] = useState(() => (initialPath ? createMemoryRouter(routes, { initialEntries: [initialPath] }) : createBrowserRouter(routes)));
  return (
    <QueryClientProvider client={queryClient}>
      <LepideProvider link={RouterLink}>
        <ThemeProvider>
          <ToastProvider>
            <div className="app lf">
              <RouterProvider router={router} />
            </div>
            <TooltipHost />
          </ToastProvider>
        </ThemeProvider>
      </LepideProvider>
    </QueryClientProvider>
  );
}
