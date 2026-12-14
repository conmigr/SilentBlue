function setSession(res, token) {
  res.cookie("session", token, { httpOnly: true, sameSite: "None" });
}
