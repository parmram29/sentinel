
import { AlertTriangle, Loader2 } from "lucide-react";

export function LoadingScreen() {
  return (
    <div className="min-h-screen bg-ground flex items-center justify-center">
      <Loader2 className="w-8 h-8 text-eyeshine animate-spin" />
    </div>
  );
}
