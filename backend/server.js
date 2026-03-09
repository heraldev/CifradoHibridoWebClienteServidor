const express = require('express');
const cors = require('cors');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(cors());

//Generamos llaves RSA (RSAkey->DER>base64->PEM)
const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa",{
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
});

console.log("Servidor iniciado");
console.log("Llave publica generada: " + publicKey);

//endpoint public key  - que consulta el front para obtener la public key y poder cifrar el mensaje
//osea queda expuesta la llave publica
app.get("/api/publicKey", (req, res) => {
    res.json({
        publicKey: publicKey,
    });
});

//recibir mensaje cifrado, para decifrar y leer el mensaje original
app.post("/api/Message", (req,res) => {

    try {
        //1. recopila los datos enviados del front
        const {encryptedMessage, encryptedKey, iv } = req.body;
        
        // Obtenemos la llave simetrica AES decifrando ahora con la llave privada asimetrica-RSA
        const aesKey = crypto.privateDecrypt(
            {
                key: privateKey, //le pasamos la llave privada RSA
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, 
                oaepHash: "sha256"
            },
        Buffer.from(encryptedKey, "base64") //convierte de base 64 a bytes
        );

        //2. decifrar mensaje AES (una vez obtenemos la llave AES)
        const decipher = crypto.createDecipheriv(
            "aes-256-cbc",
            aesKey, //le pasamos la llave AES
            Buffer.from(iv,"base64") //convertimos el vector de base64 a bytes
        );

        let decrypted = decipher.update( //comienza el decifrado del mensaje
            encryptedMessage,
            "base64",
            "utf8"
        );

        decrypted += decipher.final("utf8"); //concluimos le decifrado

        console.log("Mensaje recibido y decifrado:");
        console.log(decrypted);

        res.json({ //este es para el navegador
            message: "Mensaje recibido correctamente",
        });

    } catch (err) {

        console.log("Error:", err);
        res.status(500).json({
            message: "Error al decifrar",
        });

    }
});

app.listen(3000, () => {
    console.log("Servidor corriendo en http://localhost:3000");
});
