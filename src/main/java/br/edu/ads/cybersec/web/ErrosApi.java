package br.edu.ads.cybersec.web;

import org.springframework.context.MessageSource;
import org.springframework.context.annotation.Profile;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.ProblemDetail;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.orm.ObjectOptimisticLockingFailureException;
import org.springframework.validation.BindException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.method.annotation.MethodArgumentTypeMismatchException;
import org.springframework.web.server.ResponseStatusException;

import java.util.Locale;
import java.util.Map;

@Profile("!importacao")
@RestControllerAdvice
class ErrosApi {
    private final MessageSource mensagens;

    ErrosApi(MessageSource mensagens) {
        this.mensagens = mensagens;
    }

    @ExceptionHandler(ResponseStatusException.class)
    ProblemDetail status(ResponseStatusException ex, Locale locale) {
        return problema(ex.getStatusCode(), ex.getReason(), locale);
    }

    @ExceptionHandler(BindException.class)
    ProblemDetail validacao(BindException ex, Locale locale) {
        var detalhe = problema(HttpStatus.BAD_REQUEST, "erro.validacao", locale);
        detalhe.setProperty("campos", ex.getFieldErrors().stream().map(campo -> Map.of(
                "campo", campo.getField(),
                "motivo", campo.isBindingFailure()
                        ? mensagens.getMessage("erro.formato", null, locale)
                        : mensagens.getMessage(campo, locale))).toList());
        return detalhe;
    }

    @ExceptionHandler({HttpMessageNotReadableException.class, MethodArgumentTypeMismatchException.class})
    ProblemDetail formato(Locale locale) {
        return problema(HttpStatus.BAD_REQUEST, "erro.formato", locale);
    }

    @ExceptionHandler(ObjectOptimisticLockingFailureException.class)
    ProblemDetail concorrencia(Locale locale) {
        return problema(HttpStatus.CONFLICT, "erro.concorrencia", locale);
    }

    private ProblemDetail problema(HttpStatusCode status, String codigo, Locale locale) {
        String chave = codigo == null ? "erro.requisicao" : codigo;
        var detalhe = ProblemDetail.forStatusAndDetail(status,
                mensagens.getMessage(chave, null, chave, locale));
        detalhe.setProperty("code", chave);
        return detalhe;
    }
}
