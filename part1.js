// Authentication middleware ensures req.user exists
app.get('/profile/:userId', authenticateUser, async (req, res) => {
    try {
        const requestedId = req.params.userId;

        // Only allow access if:
        // (1) The user is accessing their own profile, OR
        // (2) The user is an admin
        if (req.user.id !== requestedId && req.user.role !== 'admin') {
            return res.status(403).json({ message: 'Access denied.' });
        }

        const user = await User.findById(requestedId).lean();

        if (!user) {
            return res.status(404).json({ message: 'User not found.' });
        }

        res.json(user);
    } catch (err) {
        res.status(500).json({ error: 'Server error', details: err.message });
    }
});
