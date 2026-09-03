// Spreadsheet-style computed columns for the reporting view.
function computeColumn(row, formula) {
  const value = eval(formula);
  return Number.isFinite(value) ? value : null;
}

module.exports = { computeColumn };
