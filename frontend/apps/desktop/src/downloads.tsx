import { signal } from "nsh";
import type { Remote, UpdateSettings } from "./client";
import { proxyOption } from "./proxy-editor";
import { PickerField, RowDetail, type Model } from "./ui";

export const dailyUpdates: UpdateSettings = { refresh_minutes: 1440, download_proxy: null };

export function sameSettings(a: UpdateSettings, b: UpdateSettings) {
  return a.refresh_minutes === b.refresh_minutes && a.download_proxy?.profile === b.download_proxy?.profile
    && a.download_proxy?.proxy === b.download_proxy?.proxy;
}

/** How often a list or subscription is updated, and through what. */
export function DownloadFields(props: { model: Model; value: UpdateSettings; set: (value: UpdateSettings) => void }) {
  const { model } = props;
  const { t } = model;
  const profile = () => model.config()?.profile;
  // A proxy of another profile can be kept, but not chosen here.
  const other = signal(props.value.download_proxy?.profile === profile()?.id ? null : props.value.download_proxy);
  const via = () => {
    const proxy = props.value.download_proxy;
    return !proxy ? ":direct" : proxy.profile === profile()?.id ? proxy.proxy : ":other";
  };
  const intervals = () => [
    { value: "0", title: t("manualOnly") }, { value: "60", title: t("hourly") },
    { value: "1440", title: t("daily") }, { value: "10080", title: t("weekly") },
  ];
  return <>
    <PickerField label={t("regularUpdate")} value={String(props.value.refresh_minutes)} options={intervals()} testID="update-schedule"
      set={(value) => props.set({ ...props.value, refresh_minutes: Number(value) })} />
    <PickerField label={t("downloadVia")} value={via()} testID="download-via" options={[
      { value: ":direct", title: t("direct") },
      ...(other() ? [{ value: ":other", title: t("anotherProfileProxy") }] : []),
      ...(profile()?.proxies ?? []).map(proxyOption),
    ]} set={(value) => props.set({ ...props.value, download_proxy: value === ":direct" ? null : value === ":other" ? other()
      : { profile: profile()!.id, proxy: value } })} />
  </>;
}

function timestamp(seconds: number) {
  const date = new Date(seconds * 1000);
  const [month, day, hour, minute] = [date.getMonth() + 1, date.getDate(), date.getHours(), date.getMinutes()].map((part) => String(part).padStart(2, "0"));
  return `${date.getFullYear()}-${month}-${day} ${hour}:${minute}`;
}

/** When something was last downloaded, or that the latest attempt failed. */
export function RemoteState(props: { model: Model; remote: Remote }) {
  const { t } = props.model;
  return <RowDetail tone={props.remote.failed ? "error" : undefined} text={!props.remote.updated ? t("listPending")
    : props.remote.failed ? t("oldVersion") : `${t("updatedAt")} · ${timestamp(props.remote.updated)}`} />;
}
