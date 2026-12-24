#include "napp_native.h"
#include "nopen_script_api35.h"

NP_EXPORT const np_module_v1 *NP_CALL nopen_native_v1(void)
{
    return npa35_script_module(NPA_PLUGIN_PROVIDER);
}
