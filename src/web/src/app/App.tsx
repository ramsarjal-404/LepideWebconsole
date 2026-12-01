import { EmptyState, LepideProvider, ThemeProvider, ToastProvider, TooltipHost } from '@lepide/ds-react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { useState } from 'react';
import { text } from './text';

/** M0 shell: providers only. The console shell, routing and session arrive at M1. */
export function App() {
  const [queryClient] = useState(() => new QueryClient());
  return (
    <QueryClientProvider client={queryClient}>
      <LepideProvider>
        <ThemeProvider>
          <ToastProvider>
            <main>
              <EmptyState title={text.emptyTitle} />
            </main>
            <TooltipHost />
          </ToastProvider>
        </ThemeProvider>
      </LepideProvider>
    </QueryClientProvider>
  );
}
