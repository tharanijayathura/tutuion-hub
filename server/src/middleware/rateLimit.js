export const rateLimit = (bucket) => (req, res, next) => {
  // Baseline intentionally has no rate limiting until Member 6 implements it.
  return next();
};
