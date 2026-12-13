// Deshabilitado: la administración es solo desde el servidor.
module.exports = (req, res) => { res.status(404).json({ error: 'not_found' }); };
