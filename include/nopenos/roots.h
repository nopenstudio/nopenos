#ifndef NOPENOS_ROOTS_H
#define NOPENOS_ROOTS_H

#define MAGMA_ROOT "/Magma"
#define CEKIRDEK_ROOT "/Cekirdek"
#define KABUK_ROOT "/Kabuk"
#define KABUK_COMMON KABUK_ROOT "/Ortak"
#define KABUK_USERS KABUK_ROOT "/Kullanicilar"
#define KABUK_BRIDGE KABUK_ROOT "/Kopru"
#define KABUK_ORBIT_HOME KABUK_USERS "/user-2100"
#define MAGMA_GROUP 2099u
#define MAGMA_SHELL_USER 2100u

int magma_lock_roots(void);
int magma_prepare_kabuk(void);
int magma_mount_data(void);

#endif
