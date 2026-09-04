/**
 * ===========================================================================
 *  C3.2  FILE WORKSPACE - uploaded files as a browsable list
 * ===========================================================================
 *
 *  WHAT IT DOES
 *    Owns the uploaded files, which one is open, and every operation on them:
 *    upload, open, remove, clear.
 *
 *  THE DESIGN DECISION THIS FILE ENCODES
 *    A folder upload used to be CONCATENATED into one giant payload. That was
 *    wrong in two ways at once: past a few files the payload is too large for
 *    the server to accept, and there is no way to tell which finding belongs
 *    to which file.
 *
 *    Files are kept as a LIST instead, and each carries its own status and its
 *    own findings. That is what lets you click between files without losing
 *    results, and it turns the list into coverage tracking for free.
 *
 *  WHY THE UPLOAD LOOP READS FILES ONE AT A TIME
 *    file.text() is async. Reading them in sequence keeps memory bounded on a
 *    large folder; reading all of them at once would hold every file's text in
 *    memory simultaneously.
 *
 *  EDIT THIS FILE WHEN
 *    - you change what happens on upload
 *    - (to change WHICH files are accepted, edit C3.1 - that is separate on
 *      purpose, because it is pure logic and worth testing alone)
 */
import { useRef, useState } from "react";
import type { LoadedFile } from "../../types";
import type { Editor } from "../04-audit/useEditor";
import { looksBinary, shouldSkipByName } from "./upload-filters";

export function useFileWorkspace(editor: Editor, maxPayload: number) {
  const [files, setFiles] = useState<LoadedFile[]>([]);
  const [activePath, setActivePath] = useState<string | null>(null);
  const [skippedCount, setSkippedCount] = useState(0);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const folderInputRef = useRef<HTMLInputElement>(null);

  /** Too large for the server to accept, so it can never be audited as-is. */
  const isOversized = (f: LoadedFile) => f.content.length > maxPayload;

  const resetInputs = () => {
    // Without this, selecting the SAME folder twice fires no change event.
    if (fileInputRef.current) fileInputRef.current.value = "";
    if (folderInputRef.current) folderInputRef.current.value = "";
  };

  /** Show a file's content, and its findings if it has already been audited. */
  const openFile = (path: string, source?: LoadedFile[]) => {
    const file = (source ?? files).find((f) => f.path === path);
    if (!file) return;
    setActivePath(path);
    editor.setInputCode(file.content);
    editor.setAuditResult(file.result ?? null);
    editor.setError(file.error ?? null);
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const uploaded = e.target.files;
    if (!uploaded || uploaded.length === 0) return;

    const loaded: LoadedFile[] = [];
    let skipped = 0;

    for (let i = 0; i < uploaded.length; i++) {
      const file = uploaded[i];
      const path = (file as any).webkitRelativePath || file.name;

      // Layers 1 and 2: judged from the name and size alone (C3.1).
      if (shouldSkipByName(path, file.name, file.size)) {
        skipped++;
        continue;
      }

      try {
        const content = await file.text();
        // Layer 3: the last line of defence, judged from the content itself.
        if (looksBinary(content)) {
          skipped++;
          continue;
        }
        loaded.push({ path, content, size: file.size, status: "pending" });
      } catch {
        skipped++;
      }
    }

    loaded.sort((a, b) => a.path.localeCompare(b.path));

    setFiles((prev) => {
      // Re-uploading the same path REPLACES it rather than duplicating.
      const byPath = new Map(prev.map((f) => [f.path, f]));
      for (const f of loaded) byPath.set(f.path, f);
      return [...byPath.values()].sort((a, b) => a.path.localeCompare(b.path));
    });

    setSkippedCount(skipped);
    if (loaded.length > 0) openFile(loaded[0].path, loaded);
    resetInputs();
  };

  const removeFile = (path: string) => {
    setFiles((prev) => {
      const next = prev.filter((f) => f.path !== path);
      if (activePath === path) {
        if (next.length > 0) openFile(next[0].path, next);
        else {
          setActivePath(null);
          editor.setInputCode("");
          editor.setAuditResult(null);
        }
      }
      return next;
    });
  };

  const clearFiles = () => {
    setFiles([]);
    setActivePath(null);
    setSkippedCount(0);
    resetInputs();
  };

  /** Apply a patch to one file's entry. Used by the audit runner (C4.2). */
  const patchFile = (path: string, patch: Partial<LoadedFile>) =>
    setFiles((prev) =>
      prev.map((f) => (f.path === path ? { ...f, ...patch } : f)),
    );

  return {
    files,
    activePath,
    setActivePath,
    skippedCount,
    fileInputRef,
    folderInputRef,
    isOversized,
    handleFileUpload,
    openFile,
    removeFile,
    clearFiles,
    patchFile,
  };
}
