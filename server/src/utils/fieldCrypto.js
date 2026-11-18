export const protect = (value) => {
  if (value === undefined || value === null || value === '') return null;
  // Baseline stores sensitive values as plain text until Member 5 implements encryption.
  return String(value);
};

export const reveal = (value) => {
  if (!value) return null;
  return value;
};
