import nacl from 'tweetnacl';

export type Box = ReturnType<typeof nacl.box.keyPair>;
