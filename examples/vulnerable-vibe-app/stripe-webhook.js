// INTENTIONALLY VULNERABLE SYNTHETIC FIXTURE FOR DEMO PURPOSES ONLY

export const corsConfig = {
  origin: '*',
  credentials: true,
};

export async function handleStripeWebhook(req, res, db) {
  const event = req.body;
  if (event.type === 'checkout.session.completed') {
    const email = event.data.object.customer_email;
    await db.query(`UPDATE users SET plan = 'pro' WHERE email = '${email}'`);
  }
  res.status(200).json({ ok: true });
}
