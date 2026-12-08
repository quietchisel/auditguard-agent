import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { useState } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import type { AuditGuardApiClient } from "./api/client.ts";
import { AppShell } from "./components/AppShell.tsx";
import { WorkbenchProvider } from "./context/WorkbenchContext.tsx";
import { AuditTrailPage } from "./pages/AuditTrailPage.tsx";
import { EvalsPage } from "./pages/EvalsPage.tsx";
import { PlaygroundPage } from "./pages/PlaygroundPage.tsx";
import { ReviewsPage } from "./pages/ReviewsPage.tsx";

export function createWorkbenchQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        refetchOnWindowFocus: false,
      },
    },
  });
}

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<Navigate to="/playground" replace />} />
        <Route path="/playground" element={<PlaygroundPage />} />
        <Route path="/reviews" element={<ReviewsPage />} />
        <Route path="/evals" element={<EvalsPage />} />
        <Route path="/audit-trail" element={<AuditTrailPage />} />
        <Route path="*" element={<Navigate to="/playground" replace />} />
      </Route>
    </Routes>
  );
}

export interface AppProps {
  client?: AuditGuardApiClient;
}

export function App({ client }: AppProps) {
  const [queryClient] = useState(createWorkbenchQueryClient);

  return (
    <QueryClientProvider client={queryClient}>
      <BrowserRouter>
        <WorkbenchProvider client={client}>
          <AppRoutes />
        </WorkbenchProvider>
      </BrowserRouter>
    </QueryClientProvider>
  );
}
