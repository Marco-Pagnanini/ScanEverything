import { useEffect, useState } from "react";
import type { Settings } from "../bindings/Settings";
import type { ToolInfo } from "../bindings/ToolInfo";
import { Button, Card, EmptyState, Notice, Spinner, TextInput } from "../components/base";
import "./pages.css";

type Props = {
    tools: ToolInfo[];
    load: () => Promise<Settings>;
    save: (settings: Settings) => Promise<void>;
    onSaved: () => void;
};

const isSecret = (name: string) => /KEY|TOKEN|SECRET|PASSWORD/i.test(name);

export function SettingsPage({ tools, load, save, onSaved }: Props) {
    const [env, setEnv] = useState<Settings["env"] | null>(null);
    const [saving, setSaving] = useState(false);
    const [saved, setSaved] = useState(false);
    const [error, setError] = useState<string | null>(null);

    useEffect(() => {
        load()
            .then((s) => setEnv(s.env))
            .catch((e) => setError(String(e)));
    }, [load]);

    const needing = tools.filter((t) => t.env.length > 0);

    if (needing.length === 0) {
        return <EmptyState title="Nothing to set">No tool in the catalog needs a key or a value.</EmptyState>;
    }

    if (env === null) {
        return error ? (
            <Notice tone="danger" title="Settings could not be read">
                {error}
            </Notice>
        ) : (
            <div className="se-page__loading">
                <Spinner /> Loading the settings…
            </div>
        );
    }

    function change(name: string, value: string) {
        setEnv({ ...env, [name]: value });
        setSaved(false);
    }

    function submit() {
        setSaving(true);
        setError(null);
        save({ env: env ?? {} })
            .then(() => {
                setSaved(true);
                onSaved();
            })
            .catch((e) => setError(String(e)))
            .finally(() => setSaving(false));
    }

    return (
        <div className="se-page se-settings">
            {needing.map((tool) => (
                <Card key={tool.id} title={tool.name} subtitle={tool.description}>
                    <div className="se-settings__fields">
                        {tool.env.map((name) => (
                            <label key={name} className="se-field">
                                <span className="se-mono">{name}</span>
                                <TextInput
                                    type={isSecret(name) ? "password" : "text"}
                                    autoComplete="off"
                                    spellCheck={false}
                                    placeholder={isSecret(name) ? "Paste the key" : "Value"}
                                    value={env[name] ?? ""}
                                    onChange={(e) => change(name, e.target.value)}
                                />
                            </label>
                        ))}
                    </div>
                </Card>
            ))}

            {error && (
                <Notice tone="danger" title="Settings were not saved">
                    {error}
                </Notice>
            )}

            <div className="se-settings__save">
                <Button variant="primary" loading={saving} onClick={submit}>
                    Save
                </Button>
                <span>
                    {saved
                        ? "Saved. The tools read these values at the next check and scan."
                        : "Saved on this Mac only, in ~/.scaneverything/settings.json, readable only by you. A value saved here wins over the same variable in your shell."}
                </span>
            </div>
        </div>
    );
}
