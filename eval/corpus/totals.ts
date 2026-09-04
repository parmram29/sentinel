export interface LineItem {
  quantity: number;
  unitPriceCents: number;
}

export function subtotalCents(items: LineItem[]): number {
  return items.reduce((sum, item) => sum + item.quantity * item.unitPriceCents, 0);
}

export function withTax(subtotal: number, ratePercent: number): number {
  return Math.round(subtotal * (1 + ratePercent / 100));
}
