import { icon } from "../icons.js";
import {
  h, clear, pageHeader, badge, provenanceBadge, formatZecFromZats, formatZats, formatShortTime,
  loadingState, errorState, emptyState, capabilityGate, dataTable, button, linkButton, sectionHeader, notice,
  paymentStatusBadge, paymentReference, recipientLabel, openDrawer,
} from "../ui.js";
import { openPaymentDetail } from "./payments.js";

const STATUS_OPTIONS = [
  { value: "approved", label: "Approved" },
  { value: "broadcasting", label: "Processing — broadcast in progress" },
  { value: "broadcast", label: "Processing — awaiting confirmation" },
  { value: "broadcast_unknown", label: "Needs investigation" },
  { value: "confirmed", label: "Completed" },
  { value: "failed", label: "Failed" },
  { value: "expired", label: "Expired" },
];

function renderActivity(container, ctx, payload, state) {
  const data = payload.data || {};
  const items = data.items || [];
  const counts = data.status_counts || {};
  const pending = Object.entries(counts)
    .filter(([status]) => !["confirmed", "failed", "expired", "broadcast_unknown"].includes(String(status).toLowerCase()))
    .reduce((sum, [, n]) => sum + Number(n || 0), 0);

  const filterBar = h("form", { class: "filters", onSubmit: (event) => {
      event.preventDefault();
      const form = event.currentTarget;
      state.q = form.elements.q.value.trim();
      state.status = form.elements.status.value;
      render(container, ctx, { preserveFilters: true });
    } },
    h("div", { class: "input-wrap" }, icon("search", { size: 16 }), h("input", { class: "input", name: "q", type: "search", placeholder: "Search payment, invoice, recipient, memo or transaction ID…", value: state.q || "", "aria-label": "Search activity" })),
    h("select", { class: "select", name: "status", "aria-label": "Filter activity by status" },
      h("option", { value: "", text: "All statuses" }),
      ...STATUS_OPTIONS.map((option) => h("option", { value: option.value, selected: state.status === option.value, text: option.label })),
    ),
    button("Apply filters", { type: "submit", iconName: "search", variant: "secondary" }),
    button("Reset", { type: "button", iconName: "refresh-cw", variant: "ghost", onClick: () => { state.q = ""; state.status = ""; render(container, ctx); } }),
  );

  const table = dataTable([
    { label: "Transaction", render: (p) => h("div", {}, h("div", { class: "cell-main", text: paymentReference(p) }), h("div", { class: "cell-sub", text: `Payment · ${p.invoice_id && p.memo ? p.memo : "local ledger"}` })) },
    { label: "Recipient", render: (p) => h("span", { class: "address", title: p.recipient_address || "", text: recipientLabel(p) }) },
    { label: "Amount", className: "num", render: (p) => h("div", { class: "amount-stack" }, h("div", { class: "amount-main", text: formatZecFromZats(p.amount_zatoshis) }), h("div", { class: "cell-sub", text: formatZats(p.amount_zatoshis) })) },
    { label: "Status", render: (p) => paymentStatusBadge(p.status, { ambiguous: p.ambiguous_broadcast }) },
    { label: "Date", render: (p) => h("span", { class: "subtle nowrap", text: formatShortTime(p.created_at || p.updated_at) }) },
    { label: "", render: () => h("span", { class: "row-chevron" }, icon("chevron-right", { size: 15 })) },
  ], items, {
    empty: emptyState("No activity matches", "No payment activity matches the current search or filter. Reset the filters to see everything.", { iconName: "activity" }),
    onRowClick: async (p) => {
      try {
        await openPaymentDetail(ctx, p.intent_id);
      } catch (error) {
        openDrawer("Payment details", errorState(error, () => openPaymentDetail(ctx, p.intent_id).catch(() => {})));
      }
    },
  });

  clear(container);
  container.append(
    pageHeader("Activity", "Payment and treasury activity recorded in the local stores. Open a row for the full detail.", [
      button("Refresh", { iconName: "refresh-cw", variant: "secondary", onClick: () => render(container, ctx) }),
      linkButton("Open Payments workspace", "#/payments", { variant: "secondary", iconName: "arrow-left-right" }),
    ]),
    h("div", { class: "stat-strip" },
      h("div", { class: "stat-strip__item" }, h("span", { class: "stat-strip__label", text: "Payments on record" }), h("span", { class: "stat-strip__value", text: String(data.total ?? items.length) })),
      h("div", { class: "stat-strip__item" }, h("span", { class: "stat-strip__label", text: "Matched" }), h("span", { class: "stat-strip__value", text: String(data.matched ?? items.length) })),
      h("div", { class: "stat-strip__item" }, h("span", { class: "stat-strip__label", text: "In progress" }), h("span", { class: "stat-strip__value", text: String(pending) })),
      h("div", { class: "stat-strip__item" }, h("span", { class: "stat-strip__label", text: "Completed" }), h("span", { class: "stat-strip__value", text: String(counts.confirmed ?? 0) })),
      h("div", { class: "stat-strip__spacer" }),
      provenanceBadge("live"),
    ),
    h("section", { class: "flat-section section-gap" },
      sectionHeader("Transaction activity", `${data.total ?? 0} payment(s) on record · ${data.matched ?? items.length} matched · ${items.length} shown`, [
        ...Object.entries(counts).slice(0, 3).map(([status, count]) => h("span", { class: "count-chip" }, paymentStatusBadge(status), h("span", { class: "count-chip__n", text: String(count) }))),
      ]),
      filterBar,
      table,
      data.integrity ? h("div", { class: "row row--tight table-footnote" }, h("span", { class: "subtle", text: "Local record check:" }), badge(data.integrity.status === "VERIFIED" ? "Verified locally" : data.integrity.status, data.integrity.status === "VERIFIED" ? "success" : "warn"), h("span", { class: "subtle", text: `${data.integrity.records_checked ?? 0} record(s) checked` })) : null,
    ),
    notice("Activity scope", "This timeline lists payments recorded in the local PaymentStore. It is not a full wallet blockchain history; network details for a payment are inside its Technical details.", { tone: "info", iconName: "info" }),
  );
}

export async function render(container, ctx, route = {}) {
  const query = route.query || {};
  const state = container.__activityState || { q: query.q || "", status: query.status || "" };
  container.__activityState = state;
  clear(container).appendChild(loadingState("Loading activity…"));
  try {
    const payload = await ctx.api.getPayments({ q: state.q || undefined, status: state.status || undefined, limit: 200 });
    if (!ctx.isCurrent()) return;
    ctx.setConnection("connected");
    if (!payload.available) {
      clear(container).append(pageHeader("Activity", "Payment and treasury activity recorded in the local stores."), capabilityGate(payload, "Activity"));
      return;
    }
    renderActivity(container, ctx, payload, state);
  } catch (error) {
    if (!ctx.isCurrent()) return;
    ctx.handleApiError(error);
    clear(container).append(pageHeader("Activity", "Payment and treasury activity recorded in the local stores."), errorState(error, () => render(container, ctx, route)));
  }
}
