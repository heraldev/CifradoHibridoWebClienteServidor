async function sendMessage() {

    const text = document.getElementById("message").value;

    //1. Obtener la public key del servidor(PEM->base64>DER>RSAkey)
    const response = await fetch("http://localhost:3000/api/publicKey");
    const data = await response.json();

    const publicKeyPem = data.publicKey;
    const pem = publicKeyPem
    /*Estos .replace son para quitar esas linea del formato pem en que viene la llave 
    para que pueda ser usada correctamente la llave*/
    .replace("-----BEGIN PUBLIC KEY-----","")
    .replace("-----END PUBLIC KEY-----","")
    .replace(/\n/g,""); 
    

    const binaryDer = window.atob(pem); // de ASCII a una cadena binaria
    const binaryArray = new Uint8Array(binaryDer.length); //array de bytes

    //convierte cada caracter a byte
    for(let i=0; i<binaryDer.length; i++){
        binaryArray[i] = binaryDer.charCodeAt(i);
    }

    const publicKey = await crypto.subtle.importKey(
        "spki", //formato de la llave publica
        binaryArray.buffer, //los bytes reales de la llave
        {name:"RSA-OAEP", hash:"SHA-256"}, //algoritmo
        false, //significa que la clave no se puede exportar otra vez
        ["encrypt"] //solo se usará para cifrar
    );

    /* 2. generar la llave para el cifrado simetrico-AES(con esta llave ciframos el mensaje, 
    y despue esta llave(solo la llave la ciframos con la llave publica del crifrado asimetrico RSA que obtuvimos primero; para despues enviar el paquete al backend)) */
    const aesKey = await crypto.subtle.generateKey(
        {name:"AES-CBC", length:256},
        true, //significa que si puede exportarse
        ["encrypt","decrypt"] //se usara tanto para crifrar y decifrar
    );
    //2.1 generar iv(vector de inicilizacion cifrado simetrico AES)
    const iv = crypto.getRandomValues(new Uint8Array(16));

    //2.3 convierte el mensaje a bytes para poder cifrar
    const encoded = new TextEncoder().encode(text);

    //2.4 ciframos el mensaje (secretKey,iv,mensaje en bytes)
    const encryptedMessage = await crypto.subtle.encrypt(
        { name:"AES-CBC", iv:iv }, //le pasamo el vector de inicilizacion
        aesKey, //usamos la llave del cifrado simetrico AES para cifrar el mensaje
        encoded //y le pasamos el mensahe para cifrar
    );

    //3. Exportar AES key (porque RSA necesita bytes, no un CryptoKey)
    const rawKey = await crypto.subtle.exportKey("raw", aesKey);

    //4. Cifrar AES key con RSA
    const encryptedKey = await crypto.subtle.encrypt(
        {name:"RSA-OAEP"}, //define el algoritmo que estamos usando
        publicKey, //le pasamos la llave rsa que obtuvimos del servidor y la convertimos de pem a bytes, la vamos a ocupar para cifrar
        rawKey //le pasamos la llave a encriptar, que seria la llave secreta simetrica AES
    );

    //5. Enviar al servidor
    await fetch("http://localhost:3000/api/Message",{
        method:"POST",
        headers:{
            "Content-type":"application/json"
        },

        body:JSON.stringify({
            //envia el mensaje cifrado
            encryptedMessage:btoa(
                String.fromCharCode(...new Uint8Array(encryptedMessage))
            ),
            //envia la llave simetrica-AES cifrada por llave publica-RSA
            encryptedKey:btoa(
                String.fromCharCode(...new Uint8Array(encryptedKey))
            ),
            //envia el vector de inicilizacion
            iv:btoa(
                String.fromCharCode(...iv)
            )

        })
    });
    
    alert("Mensaje enviado");

}
