package cj.geochat.ability.api;

import cj.geochat.ability.api.annotation.ApiResult;
import cj.geochat.ability.api.exception.ErrorResult;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.core.MethodParameter;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.converter.ByteArrayHttpMessageConverter;
import org.springframework.http.converter.HttpMessageConverter;
import org.springframework.http.converter.HttpMessageNotWritableException;
import org.springframework.http.converter.ResourceHttpMessageConverter;
import org.springframework.http.converter.ResourceRegionHttpMessageConverter;
import org.springframework.http.converter.StringHttpMessageConverter;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;

/**
 * 使用 @ControllerAdvice & ResponseBodyAdvice
 * 拦截Controller方法默认返回参数，统一处理返回值/响应体
 */
@ControllerAdvice
public class ApiResultHandler implements ResponseBodyAdvice<Object> {

    private static final MediaType STRUCTURED_JSON = MediaType.parseMediaType("application/*+json");

    // 标记名称
    public static final String RESPONSE_RESULT_ANN = "RESPONSE-RESULT-ANN";


    // 判断是否要执行 beforeBodyWrite 方法，true为执行，false不执行，有注解标记的时候处理返回值
    @Override
    public boolean supports(MethodParameter arg0, Class<? extends HttpMessageConverter<?>> arg1) {
        ServletRequestAttributes sra = (ServletRequestAttributes) RequestContextHolder.getRequestAttributes();
        HttpServletRequest request = sra.getRequest();
        // 判断请求是否有包装标记
        ApiResult responseResultAnn = (ApiResult) request.getAttribute(RESPONSE_RESULT_ANN);
        return responseResultAnn == null ? false : true;
    }

    // 对返回值做包装处理，如果属于异常结果，则需要再包装
    @Override
    public Object beforeBodyWrite(Object body, MethodParameter arg1, MediaType arg2,
                                  Class<? extends HttpMessageConverter<?>> arg3, ServerHttpRequest arg4, ServerHttpResponse arg5) {
        // MVC sets the status before response advice. These statuses must
        // not acquire a synthetic envelope, unlike an ordinary 200/null.
        if (arg5 instanceof ServletServerHttpResponse servletResponse) {
            int status = servletResponse.getServletResponse().getStatus();
            if (status == HttpServletResponse.SC_NO_CONTENT
                    || status == HttpServletResponse.SC_RESET_CONTENT
                    || status == HttpServletResponse.SC_NOT_MODIFIED) {
                return null;
            }
        }
        // Spring selected a native converter before running advice. Resource
        // ranges can already be collections of regions; preserve that body.
        if (ByteArrayHttpMessageConverter.class.isAssignableFrom(arg3)
                || ResourceHttpMessageConverter.class.isAssignableFrom(arg3)
                || ResourceRegionHttpMessageConverter.class.isAssignableFrom(arg3)) {
            return body;
        }
        if (body instanceof ErrorResult) {
            ErrorResult error = (ErrorResult) body;
            return R.of(error.getCode(), error.getMessage(), error.getException());
        }
        if (body instanceof R) {
            return body;
        }
        R<Object> result = R.of(ResultCode.SUCCESS, body);
        // Spring selects the converter before invoking the advice. The selected
        // String converter also applies to a String inside ResponseEntity.
        if (StringHttpMessageConverter.class.isAssignableFrom(arg3)) {
            final String json;
            try {
                json = new ObjectMapper().writeValueAsString(result);
            } catch (JsonProcessingException e) {
                throw new HttpMessageNotWritableException("Could not serialize API result", e);
            }
            HttpHeaders headers = arg5.getHeaders();
            if (arg2.isConcrete() && STRUCTURED_JSON.includes(arg2)) {
                // Keep the vendor contract without changing the envelope's
                // existing UTF-8 encoding policy.
                headers.setContentType(new MediaType(arg2, StandardCharsets.UTF_8));
            } else {
                headers.set(HttpHeaders.CONTENT_TYPE, "application/json;charset=UTF-8");
            }
            // The controller may have computed the length of the raw String.
            headers.remove(HttpHeaders.CONTENT_LENGTH);
            if (arg1.getParameterType() == String.class) {
                // Retain the existing bare-String header, but do not widen it to entities.
                headers.set(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "*");
            }
            return json;
        }
        return result;
    }
}
